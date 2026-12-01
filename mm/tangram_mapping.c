// SPDX-License-Identifier: GPL-2.0
/*
 * Per-mm live replacement of the anonymous PTE protection projection.
 * Maple, page table storage, architecture bits, COW and TLB shootdowns
 * remain under the native MM locks. Built-in providers never own a VMA or a
 * page-table pointer after those locks are dropped.
 */
#include <linux/mm.h>
#include <linux/pagewalk.h>
#include <linux/prctl.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/tangram_mapping.h>
#include <linux/userfaultfd_k.h>
#include <linux/workqueue.h>

enum tg_owner { NATIVE, CUSTOM };
enum tg_phase { IDLE, ADOPTING, ACTIVE, REVOKING, RECOVERING };

struct tg_leaf {
	spinlock_t lock;
	u8 owner;
	pgprot_t *shadow;	/* indexed like the hardware PTE page */
};

enum tg_action { PROJECT, REFRESH, INVALIDATE, PICK_READ };

/* A request covers at most a single leaf. PROJECT reads one shadow word.
 * Edits only refresh/invalidate derived state; the native syscall retains
 * the atomicity, mmap_lock and MMU notifier requirements of the full edit.
 */
struct tg_request {
	enum tg_action action;
	bool private_read;
	unsigned long start, end;
	pgprot_t prot;
};

struct tg_ops {
	bool stale;
	bool (*try_call)(struct tg_ops *, struct tg_leaf *, struct tg_request *);
};

struct tg_domain {
	struct tg_ops impl;
	struct rcu_work retire;
	unsigned long start, end;
	unsigned int count;
	/* Used only for an entire aligned PUD. A contended revoke descends. */
	rwlock_t pud_gate;
	bool pud, pud_revoked;
	struct tg_leaf leaf[];
};

struct tg_progress {
	wait_queue_head_t wait;
	atomic_long_t seq;
};
#define TG_WAIT_BUCKETS 16

struct tangram_mapping_luc {
	struct tg_progress progress[TG_WAIT_BUCKETS];
	struct mutex admin;	/* no fault or layout edit takes this mutex */
	enum tg_phase phase;
	struct tg_ops __rcu *entry, *target;
	struct tg_domain __rcu *domain;
};

static bool default_call(struct tg_ops *ops, struct tg_leaf *leaf,
			 struct tg_request *req)
{
	return leaf->owner == NATIVE;
}

static bool corten_call(struct tg_ops *ops, struct tg_leaf *leaf,
			struct tg_request *req)
{
	unsigned long addr;
	pgprot_t *slot;

	if (smp_load_acquire(&ops->stale) || leaf->owner != CUSTOM)
		return false;
	if (req->action == PICK_READ) {
		req->private_read = true;
		return true;
	}
	if (!leaf->shadow)
		return true; /* no side storage, use the canonical projection */
	if (req->action == PROJECT) {
		slot = &leaf->shadow[pte_index(req->start)];
		/* pkeys, architecture attributes and external writers remain
		 * authoritative under the native VMA protection.
		 */
		if (pgprot_val(*slot) != pgprot_val(req->prot))
			*slot = req->prot;
		req->prot = *slot;
	} else {
		for (addr = req->start; addr < req->end; addr += PAGE_SIZE)
			leaf->shadow[pte_index(addr)] = req->prot;
	}
	return true;
}

static struct tg_ops native_ops = { .try_call = default_call };

/* Under the leaf lock, a denied call has not modified any state. A thread
 * delayed across whole rounds can still hold the detached domain under RCU.
 * Its canonical result is safe; it must never enter a successor's private data.
 */
static void dispatch(struct tangram_mapping_luc *luc, struct tg_domain *d,
		     struct tg_leaf *leaf, struct tg_request *req)
{
	struct tg_ops *source = rcu_dereference(luc->entry);
	struct tg_ops *target;

	lockdep_assert_held(&leaf->lock);
	if ((source == &native_ops || source == &d->impl) &&
	    source->try_call(source, leaf, req))
		return;
	target = rcu_dereference(luc->target);
	if (target != source && (target == &native_ops || target == &d->impl))
		target->try_call(target, leaf, req);
}

static struct tg_leaf *leaf_at(struct tg_domain *d, unsigned long addr)
{
	return &d->leaf[(addr - d->start) >> PMD_SHIFT];
}

/*
 * An initially empty custom PMD has no side array. Try once per eligible
 * fault, before taking the PTL. A zeroed spare contains only hints and
 * can be offered to the current domain even if a replacement raced us.
 */
void tangram_prepare_fault_shadow(struct vm_area_struct *vma, unsigned long addr)
{
	struct tangram_mapping_luc *luc;
	struct tg_domain *d;
	struct tg_leaf *leaf;

	pgprot_t *spare __free(kfree) = NULL;

	/* Pairs with the cmpxchg publishing the initialized per-mm controller. */
	luc = smp_load_acquire(&vma->vm_mm->mapping_luc);
	if (!luc || !vma_is_anonymous(vma) || (vma->vm_flags & VM_SHARED))
		return;
retry:
	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d || addr < d->start || addr >= d->end || READ_ONCE(d->pud_revoked))
		goto out;
	leaf = leaf_at(d, addr);
	/* Only a hint for deciding whether to allocate. Recheck under both
	 * commit locks before publishing. A missed opportunity is harmless.
	 */
	if (!spare) {
		if (READ_ONCE(leaf->owner) != CUSTOM || READ_ONCE(leaf->shadow))
			goto out;
		rcu_read_unlock();
		spare = kcalloc(PTRS_PER_PTE, sizeof(*spare),
				(GFP_KERNEL_ACCOUNT & ~__GFP_RECLAIM) |
				__GFP_NOMEMALLOC | __GFP_NOWARN);
		if (spare)
			goto retry;
		return;
	}
	if (d->pud)
		read_lock(&d->pud_gate);
	spin_lock(&leaf->lock);
	if (!d->pud_revoked && leaf->owner == CUSTOM && !leaf->shadow)
		WRITE_ONCE(leaf->shadow, no_free_ptr(spare));
	spin_unlock(&leaf->lock);
	if (d->pud)
		read_unlock(&d->pud_gate);
out:
	rcu_read_unlock();
}

/* The last potentially sleeping preparation occurs before selecting a
 * protection. The caller holds the VMA protection and real PTL at commit.
 * Lock order: native VMA / PTL -> optional PUD gate -> PMD metadata.
 */
pgprot_t tangram_pte_projection(struct vm_area_struct *vma, unsigned long addr,
			       pgprot_t canonical)
{
	struct tangram_mapping_luc *luc = smp_load_acquire(&vma->vm_mm->mapping_luc);
	struct tg_domain *d;
	struct tg_leaf *leaf;
	struct tg_request req = { .action = PROJECT, .start = addr, .prot = canonical };

	if (!luc || !vma_is_anonymous(vma))
		return req.prot;
	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d || addr < d->start || addr >= d->end)
		goto out;
	if (d->pud)
		read_lock(&d->pud_gate);
	if (d->pud_revoked)
		goto out_pud;
	leaf = leaf_at(d, addr);
	spin_lock(&leaf->lock);
	dispatch(luc, d, leaf, &req);
	spin_unlock(&leaf->lock);
out_pud:
	if (d->pud)
		read_unlock(&d->pud_gate);
out:
	rcu_read_unlock();
	return req.prot;
}

/* Only non-sleeping PTE installation runs inside this guard. The native
 * PTL is already held; allocation, reclaim, and userfaultfd calls run outside.
 */
struct tg_fault_guard tangram_read_acquire(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct tangram_mapping_luc *luc = smp_load_acquire(&vma->vm_mm->mapping_luc);
	unsigned long addr = vmf->address;
	struct tg_fault_guard guard = { .mode = TANGRAM_READ_BYPASS };
	struct tg_request req = { .action = PICK_READ };
	struct tg_domain *d;

	lockdep_assert_held(vmf->ptl);
	if (!luc || userfaultfd_armed(vma))
		return guard;
	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d || addr < d->start || addr >= d->end) {
		rcu_read_unlock();
		return guard;
	}
	guard.domain = d;
	guard.leaf = leaf_at(d, addr);
	if (d->pud)
		read_lock(&d->pud_gate);
	spin_lock(&guard.leaf->lock);
	if (!d->pud_revoked)
		dispatch(luc, d, guard.leaf, &req);
	guard.mode = req.private_read ? TANGRAM_READ_CUSTOM_GUARDED :
					TANGRAM_READ_NATIVE_GUARDED;
	return guard;
}

void tangram_read_release(struct tg_fault_guard *guard)
{
	if (guard->mode == TANGRAM_READ_BYPASS)
		return;
	spin_unlock(&guard->leaf->lock);
	if (guard->domain->pud)
		read_unlock(&guard->domain->pud_gate);
	rcu_read_unlock();
}

/* Layout edits commit through one native transaction across all windows.
 * They can project each overlapping fragment without waiting for a mixed
 * range while holding mmap_write_lock. An invalidation only drops a hint.
 */
bool tangram_edit_range(struct mm_struct *mm, unsigned long start,
		       unsigned long end, const pgprot_t *prot)
{
	struct tangram_mapping_luc *luc = smp_load_acquire(&mm->mapping_luc);
	struct tg_domain *d;
	bool overlap = false;

	if (!luc)
		return false;
	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d)
		goto out;
	start = max(start, d->start);
	end = min(end, d->end);
	overlap = start < end;
	while (start < end) {
		unsigned long next = pmd_addr_end(start, end);
		struct tg_request req = {
			.action = prot ? REFRESH : INVALIDATE, .start = start,
			.end = next, .prot = prot ? *prot : __pgprot(0),
		};
		struct tg_leaf *leaf = leaf_at(d, start);

		if (d->pud)
			read_lock(&d->pud_gate);
		spin_lock(&leaf->lock);
		if (!d->pud_revoked)
			dispatch(luc, d, leaf, &req);
		spin_unlock(&leaf->lock);
		if (d->pud)
			read_unlock(&d->pud_gate);
		start = next;
	}
out:
	rcu_read_unlock();
	return overlap;
}

/* Called with mmap_write_lock: every owner publication holds mmap_read_lock
 * for just its window, so a successful inspection remains valid until the
 * native layout transaction releases the write lock.
 */
static int layout_blocker(struct tangram_mapping_luc *luc, unsigned long addr[],
			  unsigned long len[])
{
	struct tg_domain *d;
	enum tg_phase phase;
	enum tg_owner goal;
	int first = -1, blocker = -1;
	bool mixed = false;
	unsigned int f;

	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d || READ_ONCE(d->pud_revoked))
		goto out;
	/* During failed adoption the dispatch fallback still serves CUSTOM
	 * windows, but the next owner publications are all toward NATIVE.
	 */
	phase = READ_ONCE(luc->phase);
	goal = phase == ADOPTING || phase == ACTIVE ? CUSTOM : NATIVE;
	for (f = 0; f < 2; f++) {
		unsigned long start = max(d->start, addr[f]);
		unsigned long end = min(d->end, size_add(addr[f], len[f]));

		for (; start < end; start = pmd_addr_end(start, end)) {
			struct tg_leaf *leaf = leaf_at(d, start);
			int owner = READ_ONCE(leaf->owner);

			if (first < 0)
				first = owner;
			else if (first != owner)
				mixed = true;
			if (owner != goal)
				blocker = (start >> PMD_SHIFT) % TG_WAIT_BUCKETS;
		}
	}
out:
	rcu_read_unlock();
	return mixed ? blocker : -1;
}

/* The acquire pairs with the lazy controller publication. A transition
 * cannot change any window owner while the native edit holds mmap_write_lock.
 */
bool tangram_layout_changing(struct mm_struct *mm)
{
	struct tangram_mapping_luc *luc;
	enum tg_phase phase;

	/* Pair with installation of the initialized per-mm controller. */
	luc = smp_load_acquire(&mm->mapping_luc);
	if (!luc)
		return false;
	phase = READ_ONCE(luc->phase);
	return phase == ADOPTING || phase == REVOKING || phase == RECOVERING;
}

bool tangram_layout_conflict(struct mm_struct *mm, unsigned long addr, unsigned long len,
			     unsigned long dst, unsigned long dst_len, struct tg_layout_wait *wait)
{
	unsigned long addrs[] = { addr, dst }, lens[] = { len, dst_len };
	struct tangram_mapping_luc *luc;
	int bucket;

	mmap_assert_write_locked(mm);
	if (!tangram_layout_changing(mm))
		return false;
	luc = READ_ONCE(mm->mapping_luc);
	bucket = layout_blocker(luc, addrs, lens);
	if (bucket < 0)
		return false;

	/* Snapshot before unlocking. A collision or direction change makes the
	 * caller recompute the entire footprint and choose a new bucket.
	 */
	wait->progress = &luc->progress[bucket];
	wait->seq = atomic_long_read(&wait->progress->seq);
	return true;
}

int tangram_layout_wait(const struct tg_layout_wait *wait)
{
	struct tg_progress *p = wait->progress;

	return wait_event_killable(p->wait, atomic_long_read(&p->seq) != wait->seq);
}

int tangram_layout_lock(struct mm_struct *mm, unsigned long addr, unsigned long len,
			unsigned long dst, unsigned long dst_len)
{
	struct tg_layout_wait wait;
	int ret;

	for (;;) {
		ret = mmap_write_lock_killable(mm);
		if (ret)
			return ret;
		if (!tangram_layout_conflict(mm, addr, len, dst, dst_len, &wait))
			return 0;
		mmap_write_unlock(mm);
		ret = tangram_layout_wait(&wait);
		if (ret)
			return ret;
	}
}

static void advance(struct tg_progress *p)
{
	atomic_long_inc(&p->seq);
	wake_up_all(&p->wait);
}

static void window_advanced(struct tangram_mapping_luc *luc, unsigned long addr)
{
	advance(&luc->progress[(addr >> PMD_SHIFT) % TG_WAIT_BUCKETS]);
}

static void wake_all_layout(struct tangram_mapping_luc *luc)
{
	unsigned int i;

	for (i = 0; i < TG_WAIT_BUCKETS; i++)
		advance(&luc->progress[i]);
}

static int import_pud(pud_t *pud, unsigned long addr, unsigned long end,
		      struct mm_walk *walk)
{
	pud_t val = pudp_get(pud);

	if (!pud_present(val) || pud_leaf(val))
		walk->action = ACTION_CONTINUE;
	return 0;
}

static int import_pmd(pmd_t *pmd, unsigned long addr, unsigned long end,
		      struct mm_walk *walk)
{
	pgprot_t *shadow = walk->private;
	spinlock_t *ptl;
	pte_t *pte, *first;

	/* Do not split huge PMDs or allocate a hardware PTE page to import it. */
	first = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
	if (!first)
		return 0;
	for (pte = first; addr < end; pte++, addr += PAGE_SIZE)
		if (pte_present(ptep_get(pte)))
			shadow[pte_index(addr)] = walk->vma->vm_page_prot;
	pte_unmap_unlock(first, ptl);
	return 0;
}

static int private_anon(unsigned long addr, unsigned long end, struct mm_walk *walk)
{
	return !vma_is_anonymous(walk->vma) || (walk->vma->vm_flags & VM_SHARED);
}

static const struct mm_walk_ops import_ops = {
	.test_walk = private_anon,
	.pud_entry = import_pud,
	.pmd_entry = import_pmd,
	.walk_lock = PGWALK_RDLOCK,
};

static int adopt(struct mm_struct *mm, struct tg_domain *d, unsigned int i)
{
	unsigned long start = d->start + ((unsigned long)i << PMD_SHIFT);
	struct tg_leaf *leaf = &d->leaf[i];
	pgprot_t *shadow = NULL;
	int ret;

	/* An empty window has no shadow allocation. Recheck before publication. */
	ret = mmap_read_lock_killable(mm);
	if (ret)
		return ret;
	if (find_vma_intersection(mm, start, start + PMD_SIZE)) {
		mmap_read_unlock(mm);
		shadow = kcalloc(PTRS_PER_PTE, sizeof(*shadow), GFP_KERNEL_ACCOUNT);
		if (!shadow)
			return -ENOMEM;
		ret = mmap_read_lock_killable(mm);
		if (ret)
			goto free;
		ret = walk_page_range(mm, start, start + PMD_SIZE, &import_ops, shadow);
		if (ret)
			goto unlock;
	}
	spin_lock(&leaf->lock);
	WRITE_ONCE(leaf->shadow, shadow);
	WRITE_ONCE(leaf->owner, CUSTOM);
	spin_unlock(&leaf->lock);
	mmap_read_unlock(mm);
	return 0;
unlock:
	mmap_read_unlock(mm);
free:
	kfree(shadow);
	return ret;
}

static void free_domain(struct work_struct *work)
{
	struct tg_domain *d = container_of(to_rcu_work(work), struct tg_domain, retire);
	unsigned int i;

	for (i = 0; i < d->count; i++)
		kfree(d->leaf[i].shadow);
	kvfree(d);
}

/* adopted is the count of successfully published PMDs. A failed import
 * leaves the failing window and the suffix entirely native.
 */
static void revoke(struct mm_struct *mm, struct tangram_mapping_luc *luc,
		   struct tg_domain *d, unsigned int adopted)
{
	bool recovering, coarse = false;
	unsigned int i;

	lockdep_assert_held(&luc->admin);
	VM_WARN_ON_ONCE(!IS_ALIGNED(d->start | d->end, PMD_SIZE) ||
			d->start >= d->end ||
			((d->end - d->start) >> PMD_SHIFT) != d->count);
	/*
	 * Keep the dispatch direction independent of an invalid prefix count.
	 * Failed import can leave zero adopted PMDs. Normal exit owns them all.
	 */
	recovering = READ_ONCE(luc->phase) == ADOPTING;
	if (WARN_ON_ONCE(recovering ? adopted > d->count : adopted != d->count))
		adopted = d->count;

	/* layout_lock samples the selected waiter's sequence under mmap write
	 * lock. Serialize the direction change with that sample, then notify
	 * even waiters which previously chose a never-adopted suffix PMD.
	 */
	mmap_read_lock(mm);
	WRITE_ONCE(luc->phase, recovering ? RECOVERING : REVOKING);
	/* On failed installation entry is native. Its fallback must stay
	 * custom until the last previously adopted leaf returns below.
	 */
	if (!recovering)
		rcu_assign_pointer(luc->target, &native_ops);
	if (!recovering && d->pud && write_trylock(&d->pud_gate)) {
		WRITE_ONCE(d->pud_revoked, true);
		write_unlock(&d->pud_gate);
		coarse = true;
	}
	mmap_read_unlock(mm);
	if (recovering)
		wake_all_layout(luc);
	if (!coarse) {
		for (i = 0; i < adopted; i++) {
			mmap_read_lock(mm);
			spin_lock(&d->leaf[i].lock);
			WRITE_ONCE(d->leaf[i].owner, NATIVE);
			spin_unlock(&d->leaf[i].lock);
			mmap_read_unlock(mm);
			window_advanced(luc, d->start + ((unsigned long)i << PMD_SHIFT));
			cond_resched();
		}
	}
	smp_store_release(&d->impl.stale, true);
	rcu_assign_pointer(luc->entry, &native_ops);
	if (recovering)
		rcu_assign_pointer(luc->target, &native_ops);
	rcu_assign_pointer(luc->domain, NULL);
	WRITE_ONCE(luc->phase, IDLE);
	if (coarse)
		wake_all_layout(luc);
	queue_rcu_work(system_unbound_wq, &d->retire);
}

static int install(struct mm_struct *mm, struct tangram_mapping_luc *luc,
		   unsigned long start, unsigned long end)
{
	unsigned int count = (end - start) >> PMD_SHIFT, i;
	struct tg_domain *d;
	int ret;

	d = kvzalloc(struct_size(d, leaf, count), GFP_KERNEL_ACCOUNT);
	if (!d)
		return -ENOMEM;
	d->start = start;
	d->end = end;
	d->count = count;
	d->impl.try_call = corten_call;
	d->pud = end - start == PUD_SIZE && IS_ALIGNED(start, PUD_SIZE);
	rwlock_init(&d->pud_gate);
	INIT_RCU_WORK(&d->retire, free_domain);
	for (i = 0; i < count; i++)
		spin_lock_init(&d->leaf[i].lock);
	WRITE_ONCE(luc->phase, ADOPTING);
	rcu_assign_pointer(luc->target, &d->impl);
	rcu_assign_pointer(luc->domain, d);
	for (i = 0; i < count; i++) {
		ret = adopt(mm, d, i);
		if (ret) {
			revoke(mm, luc, d, i);
			return ret;
		}
		window_advanced(luc, start + ((unsigned long)i << PMD_SHIFT));
		cond_resched();
	}
	rcu_assign_pointer(luc->entry, &d->impl);
	WRITE_ONCE(luc->phase, ACTIVE);
	return 0;
}

static int owner_at(struct tangram_mapping_luc *luc, unsigned long addr)
{
	struct tg_domain *d;
	struct tg_leaf *leaf;
	int owner = NATIVE;

	rcu_read_lock();
	d = rcu_dereference(luc->domain);
	if (!d || addr < d->start || addr >= d->end)
		goto out;
	if (d->pud)
		read_lock(&d->pud_gate);
	leaf = leaf_at(d, addr);
	spin_lock(&leaf->lock);
	if (!d->pud_revoked)
		owner = leaf->owner;
	spin_unlock(&leaf->lock);
	if (d->pud)
		read_unlock(&d->pud_gate);
out:
	rcu_read_unlock();
	return owner;
}

int tangram_mapping_update(struct mm_struct *mm, unsigned long op,
			  unsigned long start, unsigned long len)
{
	struct tangram_mapping_luc *luc = smp_load_acquire(&mm->mapping_luc);
	struct tg_domain *d;
	int ret = 0;

	if (op == PR_TANGRAM_MM_QUERY)
		return !len && start < TASK_SIZE ? (luc ? owner_at(luc, start) : NATIVE) : -EINVAL;
	if (op != PR_TANGRAM_MM_DEFAULT && op != PR_TANGRAM_MM_CUSTOM)
		return -EINVAL;
	if (!len || !IS_ALIGNED(start | len, PMD_SIZE) || len > PUD_SIZE ||
	    start >= TASK_SIZE || len > TASK_SIZE - start)
		return -EINVAL;
	if (!luc) {
		struct tangram_mapping_luc *new;

		if (op == PR_TANGRAM_MM_DEFAULT)
			return 0;
		new = kzalloc(sizeof(*new), GFP_KERNEL_ACCOUNT);
		if (!new)
			return -ENOMEM;
		for (unsigned int i = 0; i < TG_WAIT_BUCKETS; i++)
			init_waitqueue_head(&new->progress[i].wait);
		mutex_init(&new->admin);
		RCU_INIT_POINTER(new->entry, &native_ops);
		RCU_INIT_POINTER(new->target, &native_ops);
		luc = cmpxchg(&mm->mapping_luc, NULL, new);
		if (!luc)
			luc = new;
		else {
			kfree(new);
			luc = smp_load_acquire(&mm->mapping_luc);
		}
	}
	if (!mutex_trylock(&luc->admin))
		return -EBUSY;
	d = rcu_dereference_protected(luc->domain, lockdep_is_held(&luc->admin));
	if (d && (d->start != start || d->end != start + len)) {
		ret = -EBUSY;
	} else if (op == PR_TANGRAM_MM_CUSTOM && !d) {
		ret = install(mm, luc, start, start + len);
	} else if (op == PR_TANGRAM_MM_DEFAULT && d) {
		revoke(mm, luc, d, d->count);
	}
	mutex_unlock(&luc->admin);
	return ret;
}

void tangram_mapping_exit(struct mm_struct *mm)
{
	struct tangram_mapping_luc *luc = mm->mapping_luc;
	struct tg_domain *d;

	/* __mmput has dropped the last user; retired domains hold no mm reference. */
	if (!luc)
		return;
	if (WARN_ON_ONCE(atomic_read(&mm->mm_users)))
		return;
	mutex_lock(&luc->admin);
	d = rcu_dereference_protected(luc->domain, lockdep_is_held(&luc->admin));
	if (d)
		revoke(mm, luc, d, d->count);
	mutex_unlock(&luc->admin);
	mm->mapping_luc = NULL;
	kfree(luc);
}
