pub(crate) enum SerializationErrorInternal {
    SliceError,
    BufferTooShort
}

#[allow(non_camel_case_types)]
#[cfg_attr(test, derive(Debug))]
pub enum SerializationError {
    // SliceErrors should not actually occur. If they do, there's a serious bug in the program.
    SliceError_Metadata,
    SliceError_Checksum,
    SliceError_KDF,
    SliceError_Algorithm,

    BufferTooShort_Checksum,
    BufferTooShort_KDF,
    BufferTooShort_Algorithm,
}

pub(crate) enum DeserializationErrorInternal {
    SliceError,
    InsufficientData,
    InvalidData
}

#[allow(non_camel_case_types)]
#[cfg_attr(test, derive(Debug))]
pub enum DeserializationError {
    // Again, SliceErrors shouldn't occur.
    SliceError_Checksum,
    SliceError_KDF,
    SliceError_Algorithm,

    InsufficientData_Metadata_Version,
    InsufficientData_Checksum,
    InsufficientData_KDF,
    InsufficientData_Algorithm,

    /// First number: Expected version (version of program), second number: Actual version (version of data)
    InvalidData_Metadata_IncompatibleVersion(u8, u8),
    InvalidData_Checksum,
    InvalidData_KDF,
    InvalidData_Algorithm
}

#[derive(Debug)]
#[allow(non_camel_case_types)]
pub enum HashingError {
    /// The error returned when trying to call .hash() on HashFunction::None.
    CalledOnNone,
    Argon2id_Params,
    Argon2id_Hashing
}
