//! The fill rules shared by the frames of multi-range responses.

/// How full a response frame is, and how full it may get.
pub(crate) struct FrameBudget {
    /// Items counted so far. An item is whatever the frame is filled with, such as a row.
    items: usize,
    /// Bytes counted so far.
    bytes: usize,
    /// Most items the frame holds.
    max_items: usize,
    /// Bytes the frame aims to stay under.
    target_bytes: usize,
}

impl FrameBudget {
    pub(crate) const fn new(max_items: usize, target_bytes: usize) -> Self {
        Self {
            items: 0,
            bytes: 0,
            max_items,
            target_bytes,
        }
    }

    /// Whether an item of `bytes` fits. A frame always takes its first item, so one large item
    /// still gets sent.
    pub(crate) const fn fits(&self, bytes: usize) -> bool {
        self.items == 0 || (self.items < self.max_items && self.bytes + bytes <= self.target_bytes)
    }

    /// Whether the frame should go out without waiting for more items.
    pub(crate) const fn is_full(&self) -> bool {
        self.items >= self.max_items || self.bytes >= self.target_bytes
    }

    /// Count one item of `bytes`.
    pub(crate) const fn add(&mut self, bytes: usize) {
        self.items += 1;
        self.bytes += bytes;
    }

    /// Start counting an empty frame.
    pub(crate) const fn reset(&mut self) {
        self.items = 0;
        self.bytes = 0;
    }
}
