use std::{array::TryFromSliceError, cmp::{max, min}, fs::File, io::{Error, Read, Write}, slice::from_raw_parts_mut};

use crate::{DeserializationErrorInternal, SerializationErrorInternal};

pub struct Range<T> where T: Ord + Copy {
	pub min: T,
	pub max: T
}
impl<T> Range<T> where T: Ord + Copy {
	pub fn narrow(&self, other: Range<T>) -> Result<Range<T>, ()> {
		let new_min = max(self.min, other.min);
		let new_max = min(self.max, other.max);
		if new_min <= new_max {
			Ok(Range { min: new_min, max: new_max })
		} else {
			Err(())
		}
	}
}

pub trait ToAndFromBytes {
	fn write_to_slice(&self, slice: &mut [u8]) -> Result<usize, Error>;
	fn from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError> where Self: Sized;
}
impl ToAndFromBytes for u8 {
	fn write_to_slice(&self, mut slice: &mut [u8]) -> Result<usize, Error> { slice.write(&self.to_be_bytes()) }
	fn from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError> { Ok(u8::from_be_bytes(slice.try_into()?)) }
}
impl ToAndFromBytes for u16 {
	fn write_to_slice(&self, mut slice: &mut [u8]) -> Result<usize, Error> { slice.write(&self.to_be_bytes()) }
	fn from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError> { Ok(u16::from_be_bytes(slice.try_into()?)) }
}
impl ToAndFromBytes for u32 {
	fn write_to_slice(&self, mut slice: &mut [u8]) -> Result<usize, Error> { slice.write(&self.to_be_bytes()) }
	fn from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError> { Ok(u32::from_be_bytes(slice.try_into()?)) }
}

pub struct DrainingSlice<'a, T> where T: Copy {
	slice: &'a [T],
}
impl<'a, T> DrainingSlice<'a, T> where T: Copy {
	pub fn from_slice(slice: &'a [T]) -> Self {
		Self { slice }
	}
}

pub(crate) trait ByteSerializable {
	/// Constructs the struct from a Source<u8>, if possible. Will advance the source.
    fn from_source(src: &mut dyn Source<u8>) -> Result<Self, DeserializationErrorInternal> where Self: Sized;
	/// The length a buffer (u8 slice) would have to have to be able to hold this struct.
	fn buf_len(&self) -> usize;
	/// Serializes the struct into a buffer. To see the length this buffer will have to have, see `buf_len()`.
    fn into_buf(&self, buf: &mut [u8]) -> Result<(), SerializationErrorInternal>;
}

/// Like an Iterator, except it can sometimes provide multiple values at once in a more efficient way.
/// Users are encouraged to provide their own implementations.
pub trait Source<T> {
	/// Fills buf with data. Returns an Error in case buf could not or only partially be filled.
	fn fill_buf(&mut self, buf: &mut [T]) -> Result<(), ()>;
}

impl Source<u8> for File {
	fn fill_buf(&mut self, buf: &mut [u8]) -> Result<(), ()> {
		self.read_exact(buf).map_err(|_| {()})
	}
}

impl<'a, T> Source<T> for DrainingSlice<'a, T> where T: Copy {
	fn fill_buf(&mut self, buf: &mut [T]) -> Result<(), ()> {
		let (used, unused) = match self.slice.split_at_checked(buf.len()) {
			Some(pair) => pair,
			None => return Err(())
		};
		buf.copy_from_slice(used);
		self.slice = unused;
		Ok(())
	}
}

impl<T> Source<T> for dyn Iterator<Item = T> {
	fn fill_buf(&mut self, buf: &mut [T]) -> Result<(), ()> {
		for dest in buf {
			let src = match self.next() {
				Some(val) => val,
				None => return Err(()),
			};
			*dest = src;
		}
		Ok(())
	}
}

impl<T> Source<T> for dyn Fn() -> T {
	fn fill_buf(&mut self, buf: &mut [T]) -> Result<(), ()> {
		for dest in buf {
			*dest = self();
		};
		Ok(())
	}
}

/// The slice is treated as a little-endian number, so that we don't have to operate on its elements in reverse order,
/// which would come with a chance of slightly decreasing performance due to the CPU pre-fetching memory in order.
pub fn increment_le_slice(slice: &mut[u8]) {
    for byte in slice {
        *byte = (*byte).wrapping_add(1);
        if *byte != 0 { return; }
    }
}

pub fn truncate_box<T>(original: Box<[T]>, splindex: usize) -> Box<[T]> {
    let ptr = Box::into_raw(original) as *mut T;
    unsafe {
        let slice = from_raw_parts_mut(ptr, splindex);
        Box::from_raw(slice)
    }
}
