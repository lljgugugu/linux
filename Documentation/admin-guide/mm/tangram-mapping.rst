.. SPDX-License-Identifier: GPL-2.0

Tangram anonymous PTE mapping update
====================================

With CONFIG_TANGRAM_MAPPING_LUC on x86-64, a process can update the
protection-projection operation for an address range in its own mm::

    prctl(PR_TANGRAM_MM_UPDATE, PR_TANGRAM_MM_CUSTOM, start, length, 0UL)
    prctl(PR_TANGRAM_MM_UPDATE, PR_TANGRAM_MM_DEFAULT, start, length, 0UL)
    prctl(PR_TANGRAM_MM_UPDATE, PR_TANGRAM_MM_QUERY, address, 0UL, 0UL)

The domain is PMD aligned, nonempty and at most one GiB. One domain can be
active per mm. Query returns 0 for native and 1 for custom, including holes
whose next anonymous PTE will enter that implementation. Repeating an
installation or removal is idempotent. A conflicting domain or concurrent
management operation returns EBUSY. Allocation or interruption during import
restores native ownership of all windows. CLONE_VM shares the domain. Fork
and exec start with native policy in the new mm.

The core publishes the target first. The entry continues to select the old
provider until every window is transferred. Each implementation checks its
authority before touching auxiliary state. If denied, the dispatcher tries
a distinct current target once under the same PMD lock. Layout edits
that span mixed owners drop mmap write protection and retry as described
below. A leaf has a lock and PMD-level owner. Import walks the
real user page tables with mmap read protection, copying the VMA page
protection for present base-page entries under their PTL. The side array
stores complete pgprot_t values. Empty windows initially use the canonical
projection. Once such a window receives mappings, an anonymous first fault
or private anonymous COW copy may allocate its side array. This optional
allocation takes place outside the PTL, RCU and provider locks, without
direct reclaim or emergency reserves. The candidate only contains empty
hints. Publication rechecks the current domain and PMD owner under the
provider locks and discards a racing spare. Each projected entry is filled
from the authoritative pgprot on demand. Allocation failure leaves the
native protection available and does not fail the mapping or fault.
Revocation uses a PUD gate for a complete aligned GiB when uncontended and
otherwise changes one PMD at a time. Retired instances become stale and
are freed by RCU work. No hardware PTE bit is reserved for this experiment.

If importing PMD number k fails, only PMDs 0 through k-1 have changed
owner. The entry still points to native and its fallback still points to
custom. Recovery returns those k PMDs individually. A native call denied
on a PMD still in the prefix can therefore reach the custom provider until
the owner changes under the leaf lock. A call on a returned PMD or in the
untouched suffix runs through native. After the last return the controller
can mark custom stale, reset the fallback and retire the domain. Failure
on the first PMD retires an empty prefix. Recovery always starts at PMD 0
and advances by whole PMDs. Ordinary edits may cover fewer pages, but each
window has one execution owner throughout the edit. DEBUG_VM checks that
the domain endpoints and PMD count agree at revocation.

Mixed-range layout waiters use the transfer direction independently of
the dispatch fallback. For example, after PMD 0 was adopted, a move
between PMDs 0 and 1 can be waiting for PMD 1 to become custom. If PMD 1
fails to import, it will stay native. Changing the phase to recovering
under mmap read protection orders the reversal against a layout thread
selecting its wait bucket and sampling its counter under mmap write
protection. The controller wakes every bucket on reversal. On retry, the
thread can wait for PMD 0 to return to native if the range is still mixed.
Each returned PMD subsequently wakes its own bucket. The sequence change
is the wait predicate. A woken thread reacquires mmap write protection to
read the actual owners, including after a bucket collision.

For an ordinary first read in a private anonymous base-page mapping, native
uses its shared zero page. If the VMA already has an anon_vma, the custom
provider tries to allocate a private, clean, initially write-protected zeroed
folio. A single allocation and memcg charge use a non-reclaiming GFP mask.
When either fails, the fault reacquires the PTL, checks the original PTE,
address-space stability and userfaultfd, and installs the native zero page
if still appropriate. The optimization never allocates an anon_vma. A first
read in a fresh VMA can therefore use the shared zero page even when its
window is custom. Writes retain the native anon_vma preparation and fault
retry contract. A successful private allocation uses the normal anonymous
rmap and LRU paths and can consume memory earlier. The test inspects the
present/exclusive pagemap bits when procfs exports them.
Userfaultfd, huge translations and architectures forbidding the shared zero
page retain their native policy. Allocation takes place outside local commit
locks. The provider revalidates under the real PTL. A scoped read guard
distinguishes bypass, guarded native and guarded custom. Both guarded modes
release the leaf, optional PUD lock and RCU borrow when their C block exits.
In particular, a revoked provisional allocation releases the entire guard
before dropping the folio or PTL. A successful private first read uses
vm_page_prot directly under the guard. Its shadow slot keeps whatever
value it already had. A later write may reuse the exclusive folio without
a projection lookup. The next PROJECT checks the slot against vm_page_prot.

For a successful optional private folio, the nesting is PTL, optional PUD
gate, PMD lock, then native anon-rmap and LRU work through PTE installation.
The PTE and its mapcount are committed together under the same native rules
as a private write fault. The importer walks PTEs under their PTL and
releases it before publishing the PMD owner. The revoker never takes a PTL
under a provider lock. Validate transitive dependencies on the target kernel
with CONFIG_PROVE_LOCKING, CONFIG_DEBUG_VM and KASAN. Exercise concurrent
install/return, faults and mmap, mremap, mprotect and munmap. A Lockdep
result requires executing that workload on the instrumented kernel.

The replaceable operation also supplies pgprot_t to private anonymous PTE faults
and anonymous copy-on-write. Native code still installs the PTE, implements
COW/write protection, updates rmap, and issues TLB or MMU notifier calls.
The side lookup verifies the complete current pgprot_t under native
protection, including pkeys. An older hint can therefore never grant access.
The helper returns to the common native commit path with no provider
reference. The side array cannot authorize a fault without a VMA lookup.
A VMA-independent fault path would need a separate permission format and a
coherent update protocol for every writer of the relevant permission bits,
including pkeys and userfaultfd. Source and target currently share the same
hardware encoding.

Native mmap, mprotect, mremap and munmap retain their Maple-tree and page
table transactions. After mmap or mprotect commits, an anonymous VMA
refreshes the affected shadow slots and other VMAs invalidate them.
mremap invalidates both ranges after a successful copy. On a copy error
after partial movement, native code moves the PTEs back and attempts to
unmap the temporary destination. The VMA split needed for that cleanup
can fail. Shadow invalidation for a hole follows the actual Maple-tree
removal, after fallible splits and before PTE teardown. The public munmap
retains native write protection through PTE teardown on overlap.
User mmap checks the actual arch/file-selected address and page-aligned
length before mmap_region(), including automatic placement and fixed hints.
mremap checks an automatic destination together with its source before
moving any PTE. In-place expansion checks the extended range; in-place
shrink checks the tail being removed. Fixed multi-VMA moves check the
whole request before the first target unmap. During a transition, fixed
moves involving hugetlb or an unpredictable driver address selector require
a uniform managed domain because native alignment may widen the footprint.

When managed windows disagree, the caller snapshots its progress bucket
under mmap_write_lock, unlocks, waits, and retries from its original syscall
arguments. A wake triggers fresh VMA validation and a fresh placement;
no cached address or VMA crosses the wait. The restart occurs before map
charges, VMA edits and userfaultfd events. On x86 an execute-only mmap
can initialize the mm's pkey and update the caller's PKRU before address
selection. Native mmap file-permission hooks run once per syscall. Owner
publication takes mmap read protection for a single window, so a successful
admission under write protection remains valid through commit. Domains use
16 wait buckets; hash collisions cause safe rechecks. Unmanaged addresses
permanently use the common canonical operation. Internal do_mmap() callers which own their mmap lock and may already hold
VMA pointers, and implicit stack growth, retain their native contracts.
File mappings, huge translations, GUP and
the hardware page-table root retain their native implementations.

Build and run the native regression on an enabled kernel::

    make -C tools/testing/selftests TARGETS=mm
    tools/testing/selftests/mm/tangram_mapping
