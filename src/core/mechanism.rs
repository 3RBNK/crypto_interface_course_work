use cryptoki_sys::{
    CKF_DECRYPT, CKF_ENCRYPT, CKF_GENERATE_KEY_PAIR, CKK_VENDOR_DEFINED, CKM_VENDOR_DEFINED,
};

pub(crate) struct Mechanism {
    pub id: u64,
    pub min_key_size: u64,
    pub max_key_size: u64,
    pub flags: u64,
}

impl Mechanism {
    pub(crate) const HYBRID_KEY_PAIR_GEN: u64 = CKM_VENDOR_DEFINED as u64 + 1;
    pub(crate) const HYBRID_ENCRYPTION: u64 = CKM_VENDOR_DEFINED as u64 + 2;
    pub(crate) const HYBRID_KEY_TYPE: u64 = CKK_VENDOR_DEFINED as u64 + 1;

    pub(crate) const HYBRID: [Self; 2] = [
        Self {
            id: Self::HYBRID_KEY_PAIR_GEN,
            min_key_size: 256,
            max_key_size: 256,
            flags: CKF_GENERATE_KEY_PAIR as u64,
        },
        Self {
            id: Self::HYBRID_ENCRYPTION,
            min_key_size: 256,
            max_key_size: 256,
            flags: (CKF_ENCRYPT | CKF_DECRYPT) as u64,
        },
    ];
}
