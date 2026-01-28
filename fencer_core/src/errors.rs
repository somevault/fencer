#[derive(Debug)]
#[allow(non_camel_case_types)]
pub enum CoreError {

    // SliceErrors should not actually occur. If they do, there's a serious bug in the program.
    Serialize_SliceError_Metadata,
    Serialize_SliceError_HashFunction,
    Serialize_SliceError_HashFunction_Argon2id,
    Serialize_SliceError_Algorithm,

    Serialize_BufferTooShort_HashFunction,
    Serialize_BufferTooShort_HashFunction_Argon2id,
    Serialize_BufferTooShort_Algorithm,
    Serialize_BufferTooShort_Algorithm_AesGcmIncrementingNonce,


    // Again, SliceError shouldn't occur.
    Deserialize_SliceError_HashFunction_Argon2id,
    Deserialize_SliceError_Algorithm_AesGcmIncrementingNonce,

    Deserialize_InsufficientData_Metadata_Version,
    Deserialize_InsufficientData_HashFunction_Type,
    Deserialize_InsufficientData_HashFunction_Argon2id_Version,
    Deserialize_InsufficientData_HashFunction_Argon2id_Params,
    Deserialize_InsufficientData_HashFunction_Argon2id_Salt,
    Deserialize_InsufficientData_Algorithm_Type,
    Deserialize_InsufficientData_Algorithm_AesGcmIncrementingNonce_Version,
    Deserialize_InsufficientData_Algorithm_AesGcmIncrementingNonce_Data,

    /// First number: Expected version (version of program), second number: Actual version (version of data)
    Deserialize_InvalidData_Metadata_IncompatibleVersion(u8, u8),
    Deserialize_InvalidData_HashFunction_Type,
    Deserialize_InvalidData_HashFunction_Argon2id_Version,
    Deserialize_InvalidData_Algorithm_Type,
    Deserialize_InvalidData_Algorithm_AesGcmIncrementingNonce_Version,


    /// The error returned when trying to call .hash() on HashFunction::None.
    Hashing_None,
    Hashing_Argon2id_Params,
    Hashing_Argon2id_Hashing,
}
