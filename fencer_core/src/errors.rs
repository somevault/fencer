#[derive(Debug)]
#[repr(u8)]
pub enum CoreError {
    ImplementationError,
    RngError,
    ArgonError,

    MetadataSetError,
    MetadataGetError,
    MetadataSliceError,
    MetadataVersionError,
    MetadataAlgorithmError,
    MetadataAlgorithmVersionError,

	ReadError,
	ReadThreadRecvError,
    ReadThreadSendError,
	Overread,

    UnknownError
}
