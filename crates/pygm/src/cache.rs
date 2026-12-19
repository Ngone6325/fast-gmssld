use std::borrow::Borrow;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;

/// Number of independent cache shards (must be a power of two).
pub const NUM_SHARDS: usize = 16;

/// Default (and maximum) per-shard capacity across all shards (`16 * 128 = 2048`).
/// Matches the 128-bit Clock reference bitset (`[AtomicU64; 2]`).
pub const DEFAULT_SHARD_CAPACITY: usize = 128;

struct ClockShard<K, V> {
    index: HashMap<K, usize>,
    slots: Vec<(K, V)>,
    ref_bits: [AtomicU64; 2],
    hand: usize,
    capacity: usize,
}

#[inline]
fn find_cold_in_range(bits: &[u64; 2], from: usize, to: usize) -> Option<usize> {
    let mut pos = from;
    while pos < to {
        let w = pos >> 6;
        let bit_lo = pos & 63;
        let word_end = ((w + 1) << 6).min(to);
        let count = word_end - pos;
        let mask = if count == 64 {
            u64::MAX
        } else {
            ((1u64 << count) - 1) << bit_lo
        };
        let cold = (!bits[w]) & mask;
        if cold != 0 {
            return Some((w << 6) + cold.trailing_zeros() as usize);
        }
        pos = word_end;
    }
    None
}

#[inline]
fn clear_bits_span(ref_bits: &mut [AtomicU64; 2], from: usize, to: usize) {
    let mut pos = from;
    while pos < to {
        let w = pos >> 6;
        let bit_lo = pos & 63;
        let word_end = ((w + 1) << 6).min(to);
        let count = word_end - pos;
        let mask = if count == 64 {
            u64::MAX
        } else {
            ((1u64 << count) - 1) << bit_lo
        };
        *ref_bits[w].get_mut() &= !mask;
        pos = word_end;
    }
}

impl<K, V> ClockShard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn new(capacity: usize) -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            ref_bits: [AtomicU64::new(0), AtomicU64::new(0)],
            hand: 0,
            capacity,
        }
    }

    #[inline]
    fn mark_referenced_shared(&self, slot_idx: usize) {
        let w = slot_idx >> 6;
        let bit = 1u64 << (slot_idx & 63);
        // Avoid dirtying the cache line on repeated hot hits.
        if (self.ref_bits[w].load(Ordering::Relaxed) & bit) == 0 {
            self.ref_bits[w].fetch_or(bit, Ordering::Relaxed);
        }
    }

    #[inline]
    fn mark_referenced_mut(&mut self, slot_idx: usize) {
        let w = slot_idx >> 6;
        let bit = 1u64 << (slot_idx & 63);
        *self.ref_bits[w].get_mut() |= bit;
    }

    fn select_victim(&mut self) -> usize {
        let len = self.slots.len();
        let start = self.hand;
        let bits = [*self.ref_bits[0].get_mut(), *self.ref_bits[1].get_mut()];
        let victim =
            find_cold_in_range(&bits, start, len).or_else(|| find_cold_in_range(&bits, 0, start));
        match victim {
            Some(v) => {
                if v >= start {
                    clear_bits_span(&mut self.ref_bits, start, v);
                } else {
                    clear_bits_span(&mut self.ref_bits, start, len);
                    clear_bits_span(&mut self.ref_bits, 0, v);
                }
                self.hand = (v + 1) % len;
                v
            }
            None => {
                *self.ref_bits[0].get_mut() = 0;
                *self.ref_bits[1].get_mut() = 0;
                self.hand = (start + 1) % len;
                start
            }
        }
    }

    fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let &slot_idx = self.index.get(key)?;
        self.mark_referenced_shared(slot_idx);
        Some(self.slots[slot_idx].1.clone())
    }

    fn insert_or_get(&mut self, key: K, value: V) -> V {
        if let Some(&slot_idx) = self.index.get(&key) {
            self.mark_referenced_mut(slot_idx);
            return self.slots[slot_idx].1.clone();
        }

        if self.slots.len() < self.capacity {
            let slot_idx = self.slots.len();
            self.slots.push((key.clone(), value.clone()));
            self.mark_referenced_mut(slot_idx);
            self.index.insert(key, slot_idx);
            return value;
        }

        // O(1) bitset Clock eviction: skips hot entries and evicts one cold entry without scanning values.
        let victim = self.select_victim();
        let old_key = std::mem::replace(&mut self.slots[victim].0, key.clone());
        self.index.remove(&old_key);
        self.slots[victim].1 = value.clone();
        self.mark_referenced_mut(victim);
        self.index.insert(key, victim);
        value
    }
}

/// Align each shard lock to a 64-byte cache line to avoid false sharing across threads.
#[repr(align(64))]
struct PaddedShard<T>(T);

/// Fast per-process seeded mixer used solely to pick a shard index.
/// The inner `std::collections::HashMap` remains protected by SipHash (`RandomState`).
struct ShardHasher(u64);

impl Hasher for ShardHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let v = u64::from_ne_bytes(*chunk);
            self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        if !rest.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rest.len()].copy_from_slice(rest);
            let v = u64::from_ne_bytes(tail);
            self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn finish(&self) -> u64 {
        // SplitMix64 finalizer ensures full avalanche from high (big-endian) bytes down to low shard bits.
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Thread-safe, bounded 16-shard Clock (approximate LRU) cache.
///
/// - Read hits take only a single shard's `read()` lock and never upgrade to a write lock.
/// - Repeated hot hits avoid writing the reference bit to prevent cache-line ping-pong.
/// - Capacity pressure evicts a single cold slot inside one shard instead of clearing the whole cache.
pub struct ShardedClockCache<K, V> {
    shard_seed: u64,
    shards: [PaddedShard<RwLock<ClockShard<K, V>>>; NUM_SHARDS],
}

impl<K, V> ShardedClockCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    pub fn with_shard_capacity(capacity: usize) -> Self {
        assert!(
            capacity > 0 && capacity <= DEFAULT_SHARD_CAPACITY,
            "shard capacity must be in 1..={DEFAULT_SHARD_CAPACITY}"
        );
        let shards = std::array::from_fn(|_| PaddedShard(RwLock::new(ClockShard::new(capacity))));
        Self {
            shard_seed: RandomState::new().hash_one(0u64),
            shards,
        }
    }

    #[inline]
    fn shard_index<Q>(&self, key: &Q) -> usize
    where
        Q: Hash + ?Sized,
    {
        let mut h = ShardHasher(self.shard_seed);
        key.hash(&mut h);
        (h.finish() as usize) & (NUM_SHARDS - 1)
    }

    #[cfg(test)]
    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let shard = &self.shards[self.shard_index(key)].0;
        shard.read().get(key)
    }

    #[cfg(test)]
    #[inline]
    pub fn get_or_insert_with<F>(&self, key: K, create: F) -> V
    where
        F: FnOnce() -> V,
    {
        let idx = self.shard_index(&key);
        let shard = &self.shards[idx].0;
        if let Some(cached) = shard.read().get(&key) {
            return cached;
        }
        let created = create();
        shard.write().insert_or_get(key, created)
    }

    #[inline]
    pub fn get_or_insert_with_borrowed<Q, FK, FV>(&self, key: &Q, to_owned: FK, create: FV) -> V
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
        FK: FnOnce() -> K,
        FV: FnOnce() -> V,
    {
        let idx = self.shard_index(key);
        let shard = &self.shards[idx].0;
        if let Some(cached) = shard.read().get(key) {
            return cached;
        }
        let created = create();
        let owned_key = to_owned();
        shard.write().insert_or_get(owned_key, created)
    }

    #[inline]
    pub fn get_or_try_insert_with<E, F>(&self, key: K, create: F) -> Result<V, E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let idx = self.shard_index(&key);
        let shard = &self.shards[idx].0;
        if let Some(cached) = shard.read().get(&key) {
            return Ok(cached);
        }
        let created = create()?;
        Ok(shard.write().insert_or_get(key, created))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards.iter().map(|s| s.0.read().index.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[test]
    fn test_clock_eviction_preserves_hot_keys_in_single_shard() {
        let mut shard = ClockShard::new(4);
        for k in 0u32..4 {
            assert_eq!(shard.insert_or_get(k, k * 10), k * 10);
        }
        // First sweep clears referenced bits of 0..4, evicts 0, inserts 4.
        assert_eq!(shard.insert_or_get(4, 40), 40);
        assert_eq!(shard.index.len(), 4);
        assert!(shard.get(&0).is_none());

        // Refresh key 1 (hot) while keys 2 and 3 stay cold (referenced == false).
        assert_eq!(shard.get(&1), Some(10));
        // Inserting 5 should skip hot key 1 and evict cold key 2 instead.
        assert_eq!(shard.insert_or_get(5, 50), 50);
        assert_eq!(shard.get(&1), Some(10));
        assert!(shard.get(&2).is_none());
        assert_eq!(shard.get(&4), Some(40));
        assert_eq!(shard.get(&5), Some(50));
        assert_eq!(shard.index.len(), 4);
    }

    #[test]
    fn test_clock_bitset_full_128_slots_and_wraparound() {
        let mut shard = ClockShard::new(DEFAULT_SHARD_CAPACITY);
        for k in 0u32..128 {
            assert_eq!(shard.insert_or_get(k, k), k);
        }
        // Full bitset clears both u64 words and evicts hand=0 (key 0), setting hand=1.
        assert_eq!(shard.insert_or_get(128, 128), 128);
        assert!(shard.get(&0).is_none());
        // Mark slots 1..100 hot across both u64 words (crosses 64-bit boundary).
        for k in 1u32..100 {
            assert_eq!(shard.get(&k), Some(k));
        }
        // Next eviction should skip hot slots 1..100 and evict cold slot 100 in word 1.
        assert_eq!(shard.insert_or_get(129, 129), 129);
        assert!(shard.get(&100).is_none());
        assert_eq!(shard.get(&1), Some(1));
        assert_eq!(shard.get(&64), Some(64));
        assert_eq!(shard.get(&99), Some(99));
        assert_eq!(shard.get(&128), Some(128));
        assert_eq!(shard.get(&129), Some(129));
        assert_eq!(shard.index.len(), 128);
    }

    #[test]
    fn test_shard_distribution_for_big_endian_keys() {
        let cache: ShardedClockCache<[u8; 16], u32> =
            ShardedClockCache::with_shard_capacity(DEFAULT_SHARD_CAPACITY);
        let mut counts = [0usize; NUM_SHARDS];
        for i in 0u32..1024 {
            let mut key = [0u8; 16];
            key[12..16].copy_from_slice(&i.to_be_bytes());
            counts[cache.shard_index(&key)] += 1;
        }
        // Expect uniform spread around 64 per shard; none should be empty or exceed 128.
        assert!(
            counts.iter().all(|&c| (24..=120).contains(&c)),
            "skewed shard distribution: {counts:?}"
        );
    }

    #[test]
    fn test_sharded_cache_borrowed_lookup_and_capacity_bound() {
        let cache: ShardedClockCache<Vec<u8>, usize> = ShardedClockCache::with_shard_capacity(4);
        let creates = AtomicUsize::new(0);

        let v1 = cache.get_or_insert_with_borrowed(
            b"alpha".as_slice(),
            || b"alpha".to_vec(),
            || creates.fetch_add(1, Ordering::Relaxed) + 1,
        );
        let v2 = cache.get_or_insert_with_borrowed(
            b"alpha".as_slice(),
            || panic!("must not allocate key on cache hit"),
            || panic!("must not recompute value on cache hit"),
        );
        assert_eq!(v1, v2);
        assert_eq!(creates.load(Ordering::Relaxed), 1);

        // Insert far more keys than total capacity (16 * 4 = 64).
        for i in 0u32..500 {
            let k = i.to_be_bytes().to_vec();
            cache.get_or_insert_with(k, || i as usize);
        }
        assert!(cache.len() <= NUM_SHARDS * 4);
    }

    #[test]
    fn test_sharded_cache_try_insert_does_not_cache_errors() {
        let cache: ShardedClockCache<u32, u32> = ShardedClockCache::with_shard_capacity(4);
        let res: Result<u32, &'static str> = cache.get_or_try_insert_with(7, || Err("boom"));
        assert_eq!(res, Err("boom"));
        assert!(cache.get(&7).is_none());
        assert_eq!(
            cache.get_or_try_insert_with::<&str, _>(7, || Ok(42)),
            Ok(42)
        );
        assert_eq!(cache.get(&7), Some(42));
    }

    #[test]
    fn test_sharded_cache_concurrent_churn() {
        let cache = Arc::new(ShardedClockCache::<[u8; 16], u32>::with_shard_capacity(8));
        let mut handles = Vec::new();
        for tid in 0u32..8 {
            let c = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for round in 0u32..200 {
                    // Shared hot key across all threads
                    let mut hot = [0u8; 16];
                    hot[0] = (round % 4) as u8;
                    assert_eq!(c.get_or_insert_with(hot, || 999), 999);

                    // Cold high-cardinality keys inducing shard eviction
                    let mut cold = [0u8; 16];
                    cold[0..4].copy_from_slice(&tid.to_be_bytes());
                    cold[4..8].copy_from_slice(&round.to_be_bytes());
                    cold[15] = 1;
                    let val = tid * 1000 + round;
                    let got = c.get_or_insert_with(cold, || val);
                    assert_eq!(got, val);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(cache.len() <= NUM_SHARDS * 8);
    }
}
