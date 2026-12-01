/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TANGRAM_MAPPING_H
#define _LINUX_TANGRAM_MAPPING_H

#include <linux/cleanup.h>
#include <linux/mm_types.h>
#include <linux/mmap_lock.h>

enum tg_read_mode {
	TANGRAM_READ_BYPASS,
	TANGRAM_READ_NATIVE_GUARDED,
	TANGRAM_READ_CUSTOM_GUARDED,
};

/* Both guarded modes pin ownership until the PTE commit under the real PTL. */
struct tg_fault_guard {
	enum tg_read_mode mode;
	struct tg_domain *domain;
	struct tg_leaf *leaf;
};

/* A syscall's mm reference pins the bucket after it releases mmap_lock. */
struct tg_layout_wait {
	struct tg_progress *progress;
	long seq;
};

#ifdef CONFIG_TANGRAM_MAPPING_LUC
bool tangram_layout_changing(struct mm_struct *mm);
bool tangram_layout_conflict(struct mm_struct *mm, unsigned long addr, unsigned long len,
			     unsigned long dst, unsigned long dst_len, struct tg_layout_wait *wait);
int tangram_layout_wait(const struct tg_layout_wait *wait);
struct tg_fault_guard tangram_read_acquire(struct vm_fault *vmf);
void tangram_read_release(struct tg_fault_guard *guard);
void tangram_prepare_fault_shadow(struct vm_area_struct *vma, unsigned long addr);

int tangram_layout_lock(struct mm_struct *mm, unsigned long addr, unsigned long len,
			unsigned long dst, unsigned long dst_len);
int tangram_mapping_update(struct mm_struct *mm, unsigned long op,
			   unsigned long start, unsigned long len);
void tangram_mapping_exit(struct mm_struct *mm);
pgprot_t tangram_pte_projection(struct vm_area_struct *vma, unsigned long addr,
			       pgprot_t canonical);
bool tangram_edit_range(struct mm_struct *mm, unsigned long start,
		       unsigned long end, const pgprot_t *prot);
#else
static inline bool tangram_layout_changing(struct mm_struct *mm)
{
	return false;
}

static inline bool tangram_layout_conflict(struct mm_struct *mm, unsigned long addr,
					   unsigned long len, unsigned long dst,
					   unsigned long dst_len,
					   struct tg_layout_wait *wait)
{
	return false;
}

static inline int tangram_layout_wait(const struct tg_layout_wait *wait)
{
	return 0;
}

static inline int tangram_layout_lock(struct mm_struct *mm, unsigned long addr,
		unsigned long len, unsigned long dst, unsigned long dst_len)
{
	return mmap_write_lock_killable(mm);
}
static inline struct tg_fault_guard tangram_read_acquire(struct vm_fault *vmf)
{
	return (struct tg_fault_guard){ .mode = TANGRAM_READ_BYPASS };
}
static inline void tangram_read_release(struct tg_fault_guard *guard) { }
static inline void tangram_prepare_fault_shadow(struct vm_area_struct *vma, unsigned long addr) { }
static inline void tangram_mapping_exit(struct mm_struct *mm) { }
static inline pgprot_t tangram_pte_projection(struct vm_area_struct *vma,
		unsigned long addr, pgprot_t canonical)
{
	return canonical;
}
static inline bool tangram_edit_range(struct mm_struct *mm, unsigned long start,
		unsigned long end, const pgprot_t *prot)
{
	return false;
}
#endif

DEFINE_CLASS(tangram_read, struct tg_fault_guard, tangram_read_release(&_T),
	     tangram_read_acquire(vmf), struct vm_fault *vmf)

#endif
