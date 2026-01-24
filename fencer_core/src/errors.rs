#[derive(Debug)]
#[allow(non_camel_case_types)]
pub enum CoreError {
    Serialize_SliceError_Metadata,
    Serialize_SliceError_HashFunction,
    Serialize_SliceError_Algorithm,

    Serialize_BufferTooShort_HashFunction,
    Serialize_BufferTooShort_Algorithm,


    Deserialize_InsufficientData_Metadata_Version,
    Deserialize_InsufficientData_HashFunction_Type,
    Deserialize_InsufficientData_HashFunction_Argon2id_Params,
    Deserialize_InsufficientData_HashFunction_Argon2id_Salt,
    Deserialize_InsufficientData_Algorithm_Type,
    Deserialize_InsufficientData_Algorithm_AesGcmIncrementingNonce_Data,

    /// First number: Expected version (version of program), second number: Actual version (version of data)
    Deserialize_InvalidData_Metadata_IncompatibleVersion(u8, u8),
    Deserialize_InvalidData_HashFunction_InvalidType,
    Deserialize_InvalidData_Algorithm_InvalidType,
}
