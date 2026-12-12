use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{cmp::Reverse, collections::BinaryHeap};
// A light-weight min-heap wrapper backed by BinaryHeap<Reverse<T>>
#[derive(Clone, Default, Debug)]
pub struct MinBinaryHeap<T: Ord>(BinaryHeap<Reverse<T>>);

impl<T: Ord> MinBinaryHeap<T> {
    pub fn new() -> Self {
        Self(BinaryHeap::new())
    }

    pub fn push(&mut self, item: T) {
        self.0.push(Reverse(item));
    }

    pub fn peek_min(&self) -> Option<&T> {
        self.0.peek().map(|item| &item.0)
    }

    pub fn pop_min(&mut self) -> Option<T> {
        self.0.pop().map(|Reverse(x)| x)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl<T> Serialize for MinBinaryHeap<T>
where
    T: Serialize + Ord,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for item in self.0.iter() {
            seq.serialize_element(&item.0)?;
        }
        seq.end()
    }
}

impl<'de, T> Deserialize<'de> for MinBinaryHeap<T>
where
    T: Deserialize<'de> + Ord,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec: Vec<T> = Vec::deserialize(deserializer)?;
        let mut heap: BinaryHeap<Reverse<T>> = BinaryHeap::new();
        for v in vec {
            heap.push(Reverse(v));
        }
        Ok(MinBinaryHeap(heap))
    }
}
