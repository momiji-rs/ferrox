use crate::metrics::{QueueWaitHistogram, QueueWaitSnapshot};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

/// Shared per-child atomic metrics slot mapped into anonymous shared memory (`MAP_SHARED`).
#[repr(C, align(64))]
pub struct SharedChildSlot {
    pub pid: AtomicI32,
    pub requests_total: AtomicU64,
    pub requests_rejected: AtomicU64,
    pub requests_timed_out: AtomicU64,
    pub responses_aborted: AtomicU64,
    pub in_flight_requests: AtomicUsize,
    pub active_connections: AtomicUsize,
    pub queue_depth: AtomicUsize,
    pub ready_workers: AtomicUsize,
    pub worker_respawns: AtomicU64,
    pub max_worker_busy_us: AtomicU64,
    pub queue_wait_buckets: [AtomicU64; 15],
    pub queue_wait_count: AtomicU64,
    pub queue_wait_sum_ns: AtomicU64,
    pub rss_bytes: AtomicU64,
    pub heartbeat_seq: AtomicU64,
}

#[repr(C, align(64))]
struct SharedHeader {
    max_children: usize,
    active_children: AtomicUsize,
    retired_requests_total: AtomicU64,
    retired_requests_rejected: AtomicU64,
    retired_requests_timed_out: AtomicU64,
    retired_responses_aborted: AtomicU64,
    retired_worker_respawns: AtomicU64,
    retired_queue_wait_buckets: [AtomicU64; 15],
    retired_queue_wait_count: AtomicU64,
    retired_queue_wait_sum_ns: AtomicU64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChildMetricsSnapshot {
    pub index: usize,
    pub pid: i32,
    pub requests_total: u64,
    pub requests_rejected: u64,
    pub requests_timed_out: u64,
    pub responses_aborted: u64,
    pub in_flight_requests: usize,
    pub active_connections: usize,
    pub queue_depth: usize,
    pub ready_workers: usize,
    pub worker_respawns: u64,
    pub max_worker_busy_ms: f64,
    pub rss_bytes: u64,
    pub heartbeat_seq: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClusterMetricsSnapshot {
    pub requests_total: u64,
    pub requests_rejected: u64,
    pub requests_timed_out: u64,
    pub responses_aborted: u64,
    pub in_flight_requests: usize,
    pub active_connections: usize,
    pub queue_depth: usize,
    pub ready_workers: usize,
    pub worker_respawns: u64,
    pub max_worker_busy_ms: f64,
    pub queue_wait: QueueWaitSnapshot,
    pub children: Vec<ChildMetricsSnapshot>,
}

/// Lock-free `mmap`-backed cluster telemetry shared across `fork(2)` child processes.
pub struct SharedClusterMetrics {
    ptr: NonNull<u8>,
    byte_len: usize,
    max_children: usize,
    #[cfg(unix)]
    is_mmap: bool,
}

unsafe impl Send for SharedClusterMetrics {}
unsafe impl Sync for SharedClusterMetrics {}

impl Drop for SharedClusterMetrics {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.is_mmap {
            unsafe {
                let _ = libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.byte_len);
            }
        }
        #[cfg(not(unix))]
        unsafe {
            let layout = std::alloc::Layout::from_size_align(self.byte_len, 64).unwrap();
            std::ptr::drop_in_place(self.ptr.as_ptr().cast::<SharedHeader>());
            std::alloc::dealloc(self.ptr.as_ptr(), layout);
        }
    }
}

impl SharedClusterMetrics {
    pub fn new(num_children: usize) -> std::io::Result<Self> {
        Self::with_capacity(num_children, num_children)
    }

    pub fn with_capacity(initial_children: usize, max_children: usize) -> std::io::Result<Self> {
        assert!(initial_children > 0, "initial_children must be positive");
        assert!(
            max_children >= initial_children,
            "max_children must be >= initial_children"
        );
        let header_size = std::mem::size_of::<SharedHeader>();
        let active_bytes = Self::active_halves_bytes(max_children);
        let slot_size = std::mem::size_of::<SharedChildSlot>();
        let total = header_size + active_bytes + slot_size * (max_children * 2);

        #[cfg(unix)]
        let (ptr, is_mmap) = {
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    total,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            unsafe {
                std::ptr::write_bytes(mapped.cast::<u8>(), 0, total);
                let hdr = &mut *mapped.cast::<SharedHeader>();
                hdr.max_children = max_children;
                hdr.active_children = AtomicUsize::new(initial_children);
            }
            (
                NonNull::new(mapped.cast::<u8>()).ok_or_else(std::io::Error::last_os_error)?,
                true,
            )
        };

        #[cfg(not(unix))]
        let (ptr, is_mmap) = {
            let layout = std::alloc::Layout::from_size_align(total, 64)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let raw = unsafe { std::alloc::alloc_zeroed(layout) };
            let ptr = NonNull::new(raw)
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::OutOfMemory, "alloc"))?;
            unsafe {
                let hdr = &mut *ptr.as_ptr().cast::<SharedHeader>();
                hdr.max_children = max_children;
                hdr.active_children = AtomicUsize::new(initial_children);
            }
            (ptr, false)
        };

        Ok(Self {
            ptr,
            byte_len: total,
            max_children,
            #[cfg(unix)]
            is_mmap,
        })
    }

    #[inline]
    fn active_halves_bytes(max_children: usize) -> usize {
        (max_children * std::mem::size_of::<AtomicUsize>() + 63) & !63
    }

    #[inline]
    pub fn max_children(&self) -> usize {
        self.max_children
    }

    #[inline]
    pub fn active_children(&self) -> usize {
        self.header().active_children.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_active_children(&self, n: usize) {
        let clamped = n.clamp(1, self.max_children);
        self.header()
            .active_children
            .store(clamped, Ordering::Release);
    }

    #[inline]
    pub fn num_children(&self) -> usize {
        self.active_children()
    }

    #[inline]
    pub fn total_raw_slots(&self) -> usize {
        self.max_children * 2
    }

    #[inline]
    fn header(&self) -> &SharedHeader {
        unsafe { &*self.ptr.as_ptr().cast::<SharedHeader>() }
    }

    #[inline]
    fn active_half_atomic(&self, idx: usize) -> Option<&AtomicUsize> {
        if idx >= self.max_children {
            return None;
        }
        unsafe {
            let base = self.ptr.as_ptr().add(std::mem::size_of::<SharedHeader>());
            Some(&*base.cast::<AtomicUsize>().add(idx))
        }
    }

    #[inline]
    pub fn active_raw_slot(&self, idx: usize) -> Option<usize> {
        self.active_half_atomic(idx)
            .map(|a| idx * 2 + (a.load(Ordering::Acquire) & 1))
    }

    #[inline]
    pub fn shadow_raw_slot(&self, idx: usize) -> Option<usize> {
        self.active_half_atomic(idx)
            .map(|a| idx * 2 + ((a.load(Ordering::Acquire) ^ 1) & 1))
    }

    /// Atomically promotes the shadow half for logical child `idx` to active and returns the previous raw slot index.
    #[inline]
    pub fn promote_shadow_slot(&self, idx: usize) -> Option<usize> {
        let a = self.active_half_atomic(idx)?;
        let prev = a.fetch_xor(1, Ordering::AcqRel);
        Some(idx * 2 + (prev & 1))
    }

    #[inline]
    pub fn raw_slot(&self, raw_idx: usize) -> Option<&SharedChildSlot> {
        if raw_idx >= self.total_raw_slots() {
            return None;
        }
        unsafe {
            let base = self.ptr.as_ptr().add(
                std::mem::size_of::<SharedHeader>() + Self::active_halves_bytes(self.max_children),
            );
            let slot_ptr = base.cast::<SharedChildSlot>().add(raw_idx);
            Some(&*slot_ptr)
        }
    }

    #[inline]
    pub fn slot(&self, idx: usize) -> Option<&SharedChildSlot> {
        if idx >= self.active_children() {
            return None;
        }
        self.active_raw_slot(idx).and_then(|raw| self.raw_slot(raw))
    }

    /// Atomically banks a retired raw slot's monotonic counters into retired totals
    /// before resetting the slot for future reuse.
    pub fn bank_and_reset_raw_slot(&self, raw_idx: usize) {
        let Some(slot) = self.raw_slot(raw_idx) else {
            return;
        };
        let hdr = self.header();
        hdr.retired_requests_total.fetch_add(
            slot.requests_total.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        hdr.retired_requests_rejected.fetch_add(
            slot.requests_rejected.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        hdr.retired_requests_timed_out.fetch_add(
            slot.requests_timed_out.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        hdr.retired_responses_aborted.fetch_add(
            slot.responses_aborted.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        hdr.retired_worker_respawns.fetch_add(
            slot.worker_respawns.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        for (i, b) in slot.queue_wait_buckets.iter().enumerate() {
            hdr.retired_queue_wait_buckets[i]
                .fetch_add(b.swap(0, Ordering::AcqRel), Ordering::Relaxed);
        }
        hdr.retired_queue_wait_count.fetch_add(
            slot.queue_wait_count.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );
        hdr.retired_queue_wait_sum_ns.fetch_add(
            slot.queue_wait_sum_ns.swap(0, Ordering::AcqRel),
            Ordering::Relaxed,
        );

        slot.pid.store(0, Ordering::Release);
        slot.in_flight_requests.store(0, Ordering::Release);
        slot.active_connections.store(0, Ordering::Release);
        slot.queue_depth.store(0, Ordering::Release);
        slot.ready_workers.store(0, Ordering::Release);
        slot.max_worker_busy_us.store(0, Ordering::Release);
        slot.rss_bytes.store(0, Ordering::Release);
        slot.heartbeat_seq.store(0, Ordering::Release);
    }

    /// Atomically banks a crashed/exiting logical child's active slot counters.
    pub fn bank_and_reset_slot(&self, idx: usize) {
        if let Some(raw_idx) = self.active_raw_slot(idx) {
            self.bank_and_reset_raw_slot(raw_idx);
        }
    }

    pub fn snapshot(&self) -> ClusterMetricsSnapshot {
        let hdr = self.header();
        let mut requests_total = hdr.retired_requests_total.load(Ordering::Relaxed);
        let mut requests_rejected = hdr.retired_requests_rejected.load(Ordering::Relaxed);
        let mut requests_timed_out = hdr.retired_requests_timed_out.load(Ordering::Relaxed);
        let mut responses_aborted = hdr.retired_responses_aborted.load(Ordering::Relaxed);
        let mut worker_respawns = hdr.retired_worker_respawns.load(Ordering::Relaxed);
        let mut raw_buckets = [0u64; 15];
        for (i, b) in hdr.retired_queue_wait_buckets.iter().enumerate() {
            raw_buckets[i] = b.load(Ordering::Relaxed);
        }
        let mut qw_count = hdr.retired_queue_wait_count.load(Ordering::Relaxed);
        let mut qw_sum_ns = hdr.retired_queue_wait_sum_ns.load(Ordering::Relaxed);

        let mut in_flight_requests = 0usize;
        let mut active_connections = 0usize;
        let mut queue_depth = 0usize;
        let mut ready_workers = 0usize;
        let mut max_worker_busy_us = 0u64;

        for raw_idx in 0..self.total_raw_slots() {
            let slot = self.raw_slot(raw_idx).unwrap();
            let reqs = slot.requests_total.load(Ordering::Relaxed);
            let rej = slot.requests_rejected.load(Ordering::Relaxed);
            let to = slot.requests_timed_out.load(Ordering::Relaxed);
            let aborted = slot.responses_aborted.load(Ordering::Relaxed);
            let in_flight = slot.in_flight_requests.load(Ordering::Relaxed);
            let conns = slot.active_connections.load(Ordering::Relaxed);
            let qd = slot.queue_depth.load(Ordering::Relaxed);
            let rw = slot.ready_workers.load(Ordering::Relaxed);
            let resp = slot.worker_respawns.load(Ordering::Relaxed);
            let busy_us = slot.max_worker_busy_us.load(Ordering::Relaxed);

            requests_total = requests_total.saturating_add(reqs);
            requests_rejected = requests_rejected.saturating_add(rej);
            requests_timed_out = requests_timed_out.saturating_add(to);
            responses_aborted = responses_aborted.saturating_add(aborted);
            worker_respawns = worker_respawns.saturating_add(resp);
            in_flight_requests = in_flight_requests.saturating_add(in_flight);
            active_connections = active_connections.saturating_add(conns);
            queue_depth = queue_depth.saturating_add(qd);
            ready_workers = ready_workers.saturating_add(rw);
            if busy_us > max_worker_busy_us {
                max_worker_busy_us = busy_us;
            }
            for (i, b) in slot.queue_wait_buckets.iter().enumerate() {
                raw_buckets[i] = raw_buckets[i].saturating_add(b.load(Ordering::Relaxed));
            }
            qw_count = qw_count.saturating_add(slot.queue_wait_count.load(Ordering::Relaxed));
            qw_sum_ns = qw_sum_ns.saturating_add(slot.queue_wait_sum_ns.load(Ordering::Relaxed));
        }

        let active_n = self.active_children();
        let mut children = Vec::with_capacity(active_n);
        for idx in 0..active_n {
            let slot = self.slot(idx).unwrap();
            let pid = slot.pid.load(Ordering::Acquire);
            let reqs = slot.requests_total.load(Ordering::Relaxed);
            let rej = slot.requests_rejected.load(Ordering::Relaxed);
            let to = slot.requests_timed_out.load(Ordering::Relaxed);
            let aborted = slot.responses_aborted.load(Ordering::Relaxed);
            let in_flight = slot.in_flight_requests.load(Ordering::Relaxed);
            let conns = slot.active_connections.load(Ordering::Relaxed);
            let qd = slot.queue_depth.load(Ordering::Relaxed);
            let rw = slot.ready_workers.load(Ordering::Relaxed);
            let resp = slot.worker_respawns.load(Ordering::Relaxed);
            let busy_us = slot.max_worker_busy_us.load(Ordering::Relaxed);
            let rss_bytes = slot.rss_bytes.load(Ordering::Relaxed);
            let heartbeat_seq = slot.heartbeat_seq.load(Ordering::Acquire);

            children.push(ChildMetricsSnapshot {
                index: idx,
                pid,
                requests_total: reqs,
                requests_rejected: rej,
                requests_timed_out: to,
                responses_aborted: aborted,
                in_flight_requests: in_flight,
                active_connections: conns,
                queue_depth: qd,
                ready_workers: rw,
                worker_respawns: resp,
                max_worker_busy_ms: (busy_us as f64) / 1_000.0,
                rss_bytes,
                heartbeat_seq,
            });
        }

        ClusterMetricsSnapshot {
            requests_total,
            requests_rejected,
            requests_timed_out,
            responses_aborted,
            in_flight_requests,
            active_connections,
            queue_depth,
            ready_workers,
            worker_respawns,
            max_worker_busy_ms: (max_worker_busy_us as f64) / 1_000.0,
            queue_wait: QueueWaitHistogram::from_raw(raw_buckets, qw_count, qw_sum_ns),
            children,
        }
    }
}
