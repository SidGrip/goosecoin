//! Typed errors (02 §1, §8, §9). A block that breaks a rule gives a [`BlockError`] with the reason
//! code of the first failing check. Faults of the node itself are never a reason code.
//! Mirrors `chain3/goose3/errors.py`.

use std::fmt;

/// The outcome classes of 02 §1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NotABlock,
    InvalidHeader,
    WrongBody,
    InvalidBlock,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::NotABlock => "not a block",
            Outcome::InvalidHeader => "invalid header",
            Outcome::WrongBody => "wrong body",
            Outcome::InvalidBlock => "invalid block",
        }
    }
}

macro_rules! codes {
    ($($v:ident = $s:literal => $o:ident),* $(,)?) => {
        /// The reason codes of 02 §9, in the order 02 §9 lists them.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Code { $($v),* }
        impl Code {
            pub const ALL: &'static [Code] = &[$(Code::$v),*];
            pub fn as_str(self) -> &'static str { match self { $(Code::$v => $s),* } }
            pub fn outcome(self) -> Outcome { match self { $(Code::$v => Outcome::$o),* } }
        }
    };
}

codes! {
    ESize = "E_SIZE" => NotABlock,
    ETarget = "E_TARGET" => InvalidHeader,
    EMiner = "E_MINER" => InvalidHeader,
    EParent = "E_PARENT" => InvalidHeader,
    EHeight = "E_HEIGHT" => InvalidHeader,
    EVersion = "E_VERSION" => InvalidHeader,
    ETime = "E_TIME" => InvalidHeader,
    EPow = "E_POW" => InvalidHeader,
    EBodySize = "E_BODY_SIZE" => WrongBody,
    EBody = "E_BODY" => WrongBody,
    EBodyRoot = "E_BODY_ROOT" => WrongBody,
    ECanon = "E_CANON" => InvalidBlock,
    ESplit = "E_SPLIT" => InvalidBlock,
    ETxAmount = "E_TX_AMOUNT" => InvalidBlock,
    ETxFee = "E_TX_FEE" => InvalidBlock,
    ETxAddr = "E_TX_ADDR" => InvalidBlock,
    ETxKey = "E_TX_KEY" => InvalidBlock,
    ESnapAddr = "E_SNAP_ADDR" => InvalidBlock,
    ENewMembers = "E_NEW_MEMBERS" => InvalidBlock,
    ETxNonce = "E_TX_NONCE" => InvalidBlock,
    ETxFunds = "E_TX_FUNDS" => InvalidBlock,
    ETxSig = "E_TX_SIG" => InvalidBlock,
    EAdminNonce = "E_ADMIN_NONCE" => InvalidBlock,
    EAdminSig = "E_ADMIN_SIG" => InvalidBlock,
    ESnapTime = "E_SNAP_TIME" => InvalidBlock,
    ESnapSigners = "E_SNAP_SIGNERS" => InvalidBlock,
    ESnapConfirm = "E_SNAP_CONFIRM" => InvalidBlock,
    ESnapUser = "E_SNAP_USER" => InvalidBlock,
    ESnapSig = "E_SNAP_SIG" => InvalidBlock,
    EStateRoot = "E_STATE_ROOT" => InvalidBlock,
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A block is not valid: `code` is the reason code of the first failing check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockError {
    pub code: Code,
    pub detail: String,
}

impl BlockError {
    pub fn new(code: Code) -> Self {
        BlockError {
            code,
            detail: String::new(),
        }
    }
    pub fn with(code: Code, detail: impl Into<String>) -> Self {
        BlockError {
            code,
            detail: detail.into(),
        }
    }
    pub fn outcome(&self) -> Outcome {
        self.code.outcome()
    }
    /// 02 §2: input that fails 2.1 is not a block and has no id.
    pub fn has_id(&self) -> bool {
        self.code != Code::ESize
    }
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code, self.code.outcome().as_str())?;
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for BlockError {}

/// Everything `apply_block` can end in other than a new state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// The block breaks a rule.
    Block(BlockError),
    /// The parent given is not `header.prev` (02 §2, status UNKNOWN_PARENT). Not a reason code.
    UnknownParent,
    /// The parent passed 02 §2 and §3 but is not fully checked (02 §2, status PENDING_PARENT).
    PendingParent,
    /// A fault of the node (02 §8), or a value outside the width the rulebook states (01 §1).
    /// Never a reason code.
    NodeFault(String),
}

impl From<BlockError> for ApplyError {
    fn from(e: BlockError) -> Self {
        ApplyError::Block(e)
    }
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::Block(e) => e.fmt(f),
            ApplyError::UnknownParent => f.write_str("unknown parent"),
            ApplyError::PendingParent => f.write_str("pending parent"),
            ApplyError::NodeFault(s) => write!(f, "node fault: {s}"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Bytes that are not the one canonical encoding of an object (01 §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecError(pub &'static str);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for CodecError {}

/// Parameters that break a constraint of 06 §1: a node refuses to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamError(pub String);

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParamError {}

/// A state file is refused (05 §6). `item` is the condition of 05 §6 that failed (1 to 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateFileError {
    pub item: u8,
    pub detail: String,
}

impl StateFileError {
    pub fn new(item: u8, detail: impl Into<String>) -> Self {
        StateFileError {
            item,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for StateFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "05 §6 item {}: {}", self.item, self.detail)
    }
}

impl std::error::Error for StateFileError {}

/// An invariant of 03 §5 does not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantError(pub String);

impl fmt::Display for InvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvariantError {}
