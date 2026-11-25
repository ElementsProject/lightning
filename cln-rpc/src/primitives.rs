//! Primitive types representing [`Amount`]s, [`PublicKey`]s, ...
use anyhow::Context;
use anyhow::{Error, Result, anyhow};
use bitcoin::hashes::Hash as BitcoinHash;
use serde::{Deserialize, Serialize};
use serde::{Deserializer, Serializer};
use serde_json::Value;
use std::fmt::{Display, Formatter};
use std::str::FromStr;
use std::string::ToString;

pub use bitcoin::hashes::sha256::Hash as Sha256;
pub use bitcoin::secp256k1::PublicKey;

const MSAT_PER_SAT: u64 = 1000;
const MSAT_PER_BTC: u64 = 100_000_000_000;

#[derive(Copy, Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum ChannelState {
    OPENINGD = 0,
    CHANNELD_AWAITING_LOCKIN = 1,
    CHANNELD_NORMAL = 2,
    CHANNELD_SHUTTING_DOWN = 3,
    CLOSINGD_SIGEXCHANGE = 4,
    CLOSINGD_COMPLETE = 5,
    AWAITING_UNILATERAL = 6,
    FUNDING_SPEND_SEEN = 7,
    ONCHAIN = 8,
    DUALOPEND_OPEN_INIT = 9,
    DUALOPEND_AWAITING_LOCKIN = 10,
    CHANNELD_AWAITING_SPLICE = 11,
    DUALOPEND_OPEN_COMMITTED = 12,
    DUALOPEND_OPEN_COMMIT_READY = 13,
    CLOSED = 14,
}

/// ['The first 10 states are for `out`, the next 10 are for `in`.']
#[derive(Copy, Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum HtlcState {
    SENT_ADD_HTLC = 0,
    SENT_ADD_COMMIT = 1,
    RCVD_ADD_REVOCATION = 2,
    RCVD_ADD_ACK_COMMIT = 3,
    SENT_ADD_ACK_REVOCATION = 4,
    RCVD_ADD_ACK_REVOCATION = 5,
    RCVD_REMOVE_HTLC = 6,
    RCVD_REMOVE_COMMIT = 7,
    SENT_REMOVE_REVOCATION = 8,
    SENT_REMOVE_ACK_COMMIT = 9,
    RCVD_REMOVE_ACK_REVOCATION = 10,
    RCVD_ADD_HTLC = 11,
    RCVD_ADD_COMMIT = 12,
    SENT_ADD_REVOCATION = 13,
    SENT_ADD_ACK_COMMIT = 14,
    SENT_REMOVE_HTLC = 15,
    SENT_REMOVE_COMMIT = 16,
    RCVD_REMOVE_REVOCATION = 17,
    RCVD_REMOVE_ACK_COMMIT = 18,
    SENT_REMOVE_ACK_REVOCATION = 19,
}

#[derive(Copy, Clone, Serialize, Deserialize, Debug)]
#[allow(non_camel_case_types)]
pub enum ChannelTypeName {
    #[serde(rename = "static_remotekey/even")]
    STATIC_REMOTEKEY_EVEN = 0,
    #[serde(rename = "anchor_outputs/even")]
    ANCHOR_OUTPUTS_EVEN = 1,
    #[serde(rename = "anchors_zero_fee_htlc_tx/even")]
    ANCHORS_ZERO_FEE_HTLC_TX_EVEN = 2,
    #[serde(rename = "scid_alias/even")]
    SCID_ALIAS_EVEN = 3,
    #[serde(rename = "zeroconf/even")]
    ZEROCONF_EVEN = 4,
    #[serde(rename = "anchors/even")]
    ANCHORS_EVEN = 5,
    /// A channel type this version of the crate has no name for, as a newer
    /// `lightningd` may report. The feature bits are still in the `bits`
    /// field next to the names.
    #[serde(other, rename = "unknown")]
    UNKNOWN = 6,
}

#[derive(Copy, Clone, Serialize, Deserialize, Debug)]
#[allow(non_camel_case_types)]
pub enum AutocleanSubsystem {
    #[serde(rename = "succeededforwards")]
    SUCCEEDEDFORWARDS = 0,
    #[serde(rename = "failedforwards")]
    FAILEDFORWARDS = 1,
    #[serde(rename = "succeededpays")]
    SUCCEEDEDPAYS = 2,
    #[serde(rename = "failedpays")]
    FAILEDPAYS = 3,
    #[serde(rename = "paidinvoices")]
    PAIDINVOICES = 4,
    #[serde(rename = "expiredinvoices")]
    EXPIREDINVOICES = 5,
}

impl TryFrom<i32> for AutocleanSubsystem {
    type Error = crate::Error;

    fn try_from(value: i32) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(AutocleanSubsystem::SUCCEEDEDFORWARDS),
            1 => Ok(AutocleanSubsystem::FAILEDFORWARDS),
            2 => Ok(AutocleanSubsystem::SUCCEEDEDPAYS),
            3 => Ok(AutocleanSubsystem::FAILEDPAYS),
            4 => Ok(AutocleanSubsystem::PAIDINVOICES),
            5 => Ok(AutocleanSubsystem::EXPIREDINVOICES),
            _ => Err(anyhow!("Invalid AutocleanSubsystem {}", value)),
        }
    }
}

impl Display for AutocleanSubsystem {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AutocleanSubsystem::SUCCEEDEDFORWARDS => write!(f, "SUCCEEDEDFORWARDS"),
            AutocleanSubsystem::FAILEDFORWARDS => write!(f, "FAILEDFORWARDS"),
            AutocleanSubsystem::SUCCEEDEDPAYS => write!(f, "SUCCEEDEDPAYS"),
            AutocleanSubsystem::FAILEDPAYS => write!(f, "FAILEDPAYS"),
            AutocleanSubsystem::PAIDINVOICES => write!(f, "PAIDINVOICES"),
            AutocleanSubsystem::EXPIREDINVOICES => write!(f, "EXPIREDINVOICES"),
        }
    }
}

#[derive(Copy, Clone, Serialize, Deserialize, Debug)]
#[allow(non_camel_case_types)]
pub enum PluginSubcommand {
    #[serde(rename = "start")]
    START = 0,
    #[serde(rename = "stop")]
    STOP = 1,
    #[serde(rename = "rescan")]
    RESCAN = 2,
    #[serde(rename = "startdir")]
    STARTDIR = 3,
    #[serde(rename = "list")]
    LIST = 4,
}

impl TryFrom<i32> for PluginSubcommand {
    type Error = crate::Error;

    fn try_from(value: i32) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(PluginSubcommand::START),
            1 => Ok(PluginSubcommand::STOP),
            2 => Ok(PluginSubcommand::RESCAN),
            3 => Ok(PluginSubcommand::STARTDIR),
            4 => Ok(PluginSubcommand::LIST),
            _ => Err(anyhow!("Invalid PluginSubcommand mapping!")),
        }
    }
}

macro_rules! amount {
    ($name:ident, $field:ident, $from_fn:ident, 1) => {
        amount!(@common $name, $field, $from_fn, 1);
        amount!(@from_msat_infallible $name, $field);
    };

    ($name:ident, $field:ident, $from_fn:ident, $msat_per_unit:expr) => {
        amount!(@common $name, $field, $from_fn, $msat_per_unit);
        amount!(@from_msat_fallible $name, $field, $msat_per_unit);
    };

    (@common $name:ident, $field:ident, $from_fn:ident, $msat_per_unit:expr) => {
        #[doc = concat!("Amount type for ", stringify!($field))]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name {
            $field: u64,
        }
        #[allow(dead_code)]
        impl $name {
            pub fn from_sat(sat: u64) -> $name {
                $name {
                    $field: MSAT_PER_SAT / $msat_per_unit * sat,
                }
            }

            pub fn from_btc(btc: u64) -> $name {
                $name {
                    $field: MSAT_PER_BTC / $msat_per_unit * btc,
                }
            }

            pub fn $field(&self) -> u64 {
                self.$field
            }

            /// Adds two amounts, returning `None` if the result overflows.
            pub fn checked_add(self, rhs: Self) -> Option<Self> {
                self.$field.checked_add(rhs.$field).map($name::$from_fn)
            }

            /// Subtracts two amounts, returning `None` if the result underflows.
            pub fn checked_sub(self, rhs: Self) -> Option<Self> {
                self.$field.checked_sub(rhs.$field).map($name::$from_fn)
            }
        }

        impl std::ops::Add for $name {
            type Output = Self;

            fn add(self, rhs: Self) -> Self {
                self.checked_add(rhs)
                    .expect("attempt to add with overflow")
            }
        }

        impl std::ops::Sub for $name {
            type Output = Self;

            fn sub(self, rhs: Self) -> Self::Output {
                self.checked_sub(rhs)
                    .expect("attempt to subtract with overflow")
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                use serde::de::Error;

                let amt = u64::deserialize(deserializer)
                    .map_err(|_| Error::custom("could not parse amount"))?;

                Ok($name { $field: amt })
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_u64(self.$field)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}{}", self.$field, stringify!($field))
            }
        }

        impl From<$name> for u64 {
            fn from(a: $name) -> u64 {
                a.$field
            }
        }


        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<$name> {
                let number: u64 = s
                    .parse()
                    .context(format!("Unable to parse amount from string: {s}"))?;

                Ok($name::$from_fn(number))
            }
        }
    };

    (@from_msat_fallible $name:ident, $field:ident, $msat_per_unit:expr) => {
        impl $name {
            /// # Errors
            ///
            /// Will return `Err` if `msat` does not fit into unit.
            pub fn from_msat(msat: u64) -> Result<$name, anyhow::Error> {
                if msat % $msat_per_unit == 0 {
                    return Ok($name {
                        $field: msat / $msat_per_unit,
                    });
                }
                Err(anyhow!(
                    "msat amount does not fit into {} unit: {}",
                    stringify!($field),
                    msat
                ))
            }
        }
    };

    (@from_msat_infallible $name:ident, $field:ident) => {
        impl $name {
            pub fn from_msat(msat: u64) -> $name {
                $name { $field: msat }
            }
        }
    };
}

amount!(AmountSat, sat, from_sat, MSAT_PER_SAT);
amount!(Amount, msat, from_msat, 1);

macro_rules! amount_or_all {
    ($name:ident, $amt_name:ident, $field:ident, $from_fn:ident) => {
        /// An amount that can also be `all`. Useful for cases where you want
        /// to delegate the amount computation to the cln node.
        #[derive(Debug, Copy, Clone, PartialEq, Eq)]
        pub enum $name {
            $amt_name($amt_name),
            All,
        }

        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                match self {
                    $name::$amt_name(a) => write!(f, "{}{}", a.$field, stringify!($field)),
                    $name::All => write!(f, "all"),
                }
            }
        }
        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                match self {
                    $name::$amt_name(a) => serializer.serialize_u64(a.$field),
                    $name::All => serializer.serialize_str("all"),
                }
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                struct AmountOrAllVisitor;

                impl<'de> serde::de::Visitor<'de> for AmountOrAllVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                        f.write_str("an unsigned integer amount or \"all\"")
                    }

                    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        Ok($name::$amt_name($amt_name::$from_fn(v)))
                    }

                    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
                    where
                        E: serde::de::Error,
                    {
                        if s.eq_ignore_ascii_case("all") {
                            Ok($name::All)
                        } else {
                            let v = s
                                .parse::<u64>()
                                .map_err(|_| E::custom("could not parse amount"))?;
                            Ok($name::$amt_name($amt_name::$from_fn(v)))
                        }
                    }
                }

                deserializer.deserialize_any(AmountOrAllVisitor)
            }
        }
    };
}

amount_or_all!(AmountSatOrAll, AmountSat, sat, from_sat);
amount_or_all!(AmountOrAll, Amount, msat, from_msat);

/// An `Amount` that can also be `any`. Useful for cases in which you
/// want to delegate the Amount selection so someone else, e.g., an
/// amountless invoice.
#[derive(Debug, Copy, Clone, PartialEq)]
pub enum AmountOrAny {
    Amount(Amount),
    Any,
}

impl From<AmountSat> for Amount {
    fn from(a: AmountSat) -> Amount {
        Amount::from_sat(a.sat)
    }
}

impl TryFrom<Amount> for AmountSat {
    type Error = anyhow::Error;
    /// # Errors
    ///
    /// Will return `Err` if `msat` is not evenly divisible by 1000.
    fn try_from(a: Amount) -> Result<AmountSat, Self::Error> {
        AmountSat::from_msat(a.msat)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortChannelId(u64);

impl Serialize for ShortChannelId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ShortChannelId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScidVisitor;

        impl<'de> serde::de::Visitor<'de> for ScidVisitor {
            type Value = ShortChannelId;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a short_channel_id string in BLOCKxTXxOUT format")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                ShortChannelId::from_str(s).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ScidVisitor)
    }
}

impl FromStr for ShortChannelId {
    type Err = crate::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (block_s, rest) = s
            .split_once('x')
            .ok_or_else(|| anyhow!("Malformed short_channel_id: element count mismatch"))?;
        let (txindex_s, outnum_s) = rest
            .split_once('x')
            .ok_or_else(|| anyhow!("Malformed short_channel_id: element count mismatch"))?;
        if outnum_s.contains('x') {
            return Err(anyhow!(
                "Malformed short_channel_id: element count mismatch"
            ));
        }

        let block: u64 = block_s
            .parse()
            .with_context(|| format!("Malformed short_channel_id: {}", s))?;
        let txindex: u64 = txindex_s
            .parse()
            .with_context(|| format!("Malformed short_channel_id: {}", s))?;
        let outnum: u64 = outnum_s
            .parse()
            .with_context(|| format!("Malformed short_channel_id: {}", s))?;

        // block and txindex are 3 bytes, outnum is 2 bytes: anything
        // larger would spill into the neighbouring field.
        if block > 0xFFFFFF || txindex > 0xFFFFFF || outnum > 0xFFFF {
            return Err(anyhow!(
                "Malformed short_channel_id: {} has an element out of range",
                s
            ));
        }

        Ok(ShortChannelId((block << 40) | (txindex << 16) | outnum))
    }
}
impl From<u64> for ShortChannelId {
    fn from(scid: u64) -> Self {
        ShortChannelId(scid)
    }
}
impl Display for ShortChannelId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}x{}x{}", self.block(), self.txindex(), self.outnum())
    }
}
impl ShortChannelId {
    pub fn block(&self) -> u32 {
        (self.0 >> 40) as u32 & 0xFFFFFF
    }
    pub fn txindex(&self) -> u32 {
        (self.0 >> 16) as u32 & 0xFFFFFF
    }
    pub fn outnum(&self) -> u16 {
        self.0 as u16 & 0xFFFF
    }
    pub fn to_u64(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortChannelIdDir {
    pub short_channel_id: ShortChannelId,
    pub direction: u32,
}
impl Serialize for ShortChannelIdDir {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ShortChannelIdDir {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScidDirVisitor;

        impl<'de> serde::de::Visitor<'de> for ScidDirVisitor {
            type Value = ShortChannelIdDir;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a short_channel_id_dir string in BLOCKxTXxOUT/DIR format")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                ShortChannelIdDir::from_str(s).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(ScidDirVisitor)
    }
}
impl FromStr for ShortChannelIdDir {
    type Err = crate::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (scid_s, dir_s) = s
            .split_once('/')
            .ok_or_else(|| anyhow!("Malformed short_channel_id_dir: element count mismatch"))?;
        if dir_s.contains('/') {
            return Err(anyhow!(
                "Malformed short_channel_id_dir: element count mismatch"
            ));
        }
        let direction = dir_s.parse::<u32>()?;
        if direction > 1 {
            return Err(anyhow!(
                "Malformed short_channel_id_dir: direction {} out of range",
                direction
            ));
        }

        Ok(ShortChannelIdDir {
            short_channel_id: ShortChannelId::from_str(scid_s)?,
            direction,
        })
    }
}
impl Display for ShortChannelIdDir {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}x{}x{}/{}",
            self.short_channel_id.block(),
            self.short_channel_id.txindex(),
            self.short_channel_id.outnum(),
            self.direction
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Secret([u8; 32]);

impl TryFrom<Vec<u8>> for Secret {
    type Error = crate::Error;
    fn try_from(v: Vec<u8>) -> Result<Self, crate::Error> {
        if v.len() != 32 {
            Err(anyhow!("Unexpected secret length: {}", hex::encode(v)))
        } else {
            Ok(Secret(v.try_into().unwrap()))
        }
    }
}

impl Serialize for Secret {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buf = [0u8; 64];
        hex::encode_to_slice(self.0, &mut buf).expect("32 bytes encode to 64 hex bytes");
        let s = std::str::from_utf8(&buf).expect("hex is valid UTF-8");
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretVisitor;

        impl<'de> serde::de::Visitor<'de> for SecretVisitor {
            type Value = Secret;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 64-character hex-encoded secret")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let mut bytes = [0u8; 32];
                hex::decode_to_slice(s, &mut bytes).map_err(|e| match e {
                    hex::FromHexError::InvalidStringLength => {
                        E::custom("not a valid hex-encoded hash")
                    }
                    _ => E::custom("not a valid hex string"),
                })?;
                Ok(Secret(bytes))
            }
        }

        deserializer.deserialize_str(SecretVisitor)
    }
}

impl Secret {
    pub fn to_vec(self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl From<Secret> for [u8; 32] {
    fn from(s: Secret) -> [u8; 32] {
        s.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Outpoint {
    pub txid: Sha256,
    pub outnum: u32,
}

impl Serialize for Outpoint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut buf = [0u8; 64];
        hex::encode_to_slice(&self.txid, &mut buf).expect("32 bytes encode to 64 hex bytes");
        let txid_hex = std::str::from_utf8(&buf).expect("hex is valid UTF-8");
        serializer.collect_str(&format_args!("{}:{}", txid_hex, self.outnum))
    }
}

impl<'de> Deserialize<'de> for Outpoint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OutpointVisitor;

        impl<'de> serde::de::Visitor<'de> for OutpointVisitor {
            type Value = Outpoint;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a txid:outnum string")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let (txid_s, outnum_s) = s
                    .split_once(':')
                    .ok_or_else(|| E::custom("not a valid txid:output tuple"))?;
                if outnum_s.contains(':') {
                    return Err(E::custom("not a valid txid:output tuple"));
                }

                let mut txid_bytes = [0u8; 32];
                hex::decode_to_slice(txid_s, &mut txid_bytes).map_err(|e| match e {
                    hex::FromHexError::InvalidStringLength => {
                        E::custom(format!("Invalid TxId: {}", e))
                    }
                    _ => E::custom("not a valid hex encoded txid"),
                })?;

                let txid = Sha256::from_slice(&txid_bytes)
                    .map_err(|e| E::custom(format!("Invalid TxId: {}", e)))?;

                let outnum: u32 = outnum_s
                    .parse()
                    .map_err(|e| E::custom(format!("{} is not a valid number: {}", s, e)))?;

                Ok(Outpoint { txid, outnum })
            }
        }

        deserializer.deserialize_str(OutpointVisitor)
    }
}

#[derive(Copy, Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChannelSide {
    LOCAL,
    REMOTE,
}

impl TryFrom<i32> for ChannelSide {
    type Error = crate::Error;

    fn try_from(value: i32) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(ChannelSide::LOCAL),
            1 => Ok(ChannelSide::REMOTE),
            _ => Err(anyhow!(
                "Invalid ChannelSide mapping, only 0 or 1 are allowed"
            )),
        }
    }
}

impl TryFrom<i32> for ChannelState {
    type Error = crate::Error;

    fn try_from(value: i32) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(ChannelState::OPENINGD),
            1 => Ok(ChannelState::CHANNELD_AWAITING_LOCKIN),
            2 => Ok(ChannelState::CHANNELD_NORMAL),
            3 => Ok(ChannelState::CHANNELD_SHUTTING_DOWN),
            4 => Ok(ChannelState::CLOSINGD_SIGEXCHANGE),
            5 => Ok(ChannelState::CLOSINGD_COMPLETE),
            6 => Ok(ChannelState::AWAITING_UNILATERAL),
            7 => Ok(ChannelState::FUNDING_SPEND_SEEN),
            8 => Ok(ChannelState::ONCHAIN),
            9 => Ok(ChannelState::DUALOPEND_OPEN_INIT),
            10 => Ok(ChannelState::DUALOPEND_AWAITING_LOCKIN),
            11 => Ok(ChannelState::CHANNELD_AWAITING_SPLICE),
            12 => Ok(ChannelState::DUALOPEND_OPEN_COMMITTED),
            13 => Ok(ChannelState::DUALOPEND_OPEN_COMMIT_READY),
            14 => Ok(ChannelState::CLOSED),
            _ => Err(anyhow!("Invalid channel state {}", value)),
        }
    }
}

impl Display for ChannelState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelState::OPENINGD => write!(f, "OPENINGD"),
            ChannelState::CHANNELD_AWAITING_LOCKIN => write!(f, "CHANNELD_AWAITING_LOCKIN"),
            ChannelState::CHANNELD_NORMAL => write!(f, "CHANNELD_NORMAL"),
            ChannelState::CHANNELD_SHUTTING_DOWN => write!(f, "CHANNELD_SHUTTING_DOWN"),
            ChannelState::CLOSINGD_SIGEXCHANGE => write!(f, "CLOSINGD_SIGEXCHANGE"),
            ChannelState::CLOSINGD_COMPLETE => write!(f, "CLOSINGD_COMPLETE"),
            ChannelState::AWAITING_UNILATERAL => write!(f, "AWAITING_UNILATERAL"),
            ChannelState::FUNDING_SPEND_SEEN => write!(f, "FUNDING_SPEND_SEEN"),
            ChannelState::ONCHAIN => write!(f, "ONCHAIN"),
            ChannelState::DUALOPEND_OPEN_INIT => write!(f, "DUALOPEND_OPEN_INIT"),
            ChannelState::DUALOPEND_AWAITING_LOCKIN => write!(f, "DUALOPEND_AWAITING_LOCKIN"),
            ChannelState::CHANNELD_AWAITING_SPLICE => write!(f, "CHANNELD_AWAITING_SPLICE"),
            ChannelState::DUALOPEND_OPEN_COMMITTED => write!(f, "DUALOPEND_OPEN_COMMITTED"),
            ChannelState::DUALOPEND_OPEN_COMMIT_READY => write!(f, "DUALOPEND_OPEN_COMMIT_READY"),
            ChannelState::CLOSED => write!(f, "CLOSED"),
        }
    }
}

impl From<i32> for ChannelTypeName {
    fn from(value: i32) -> Self {
        match value {
            0 => ChannelTypeName::STATIC_REMOTEKEY_EVEN,
            1 => ChannelTypeName::ANCHOR_OUTPUTS_EVEN,
            2 => ChannelTypeName::ANCHORS_ZERO_FEE_HTLC_TX_EVEN,
            3 => ChannelTypeName::SCID_ALIAS_EVEN,
            4 => ChannelTypeName::ZEROCONF_EVEN,
            5 => ChannelTypeName::ANCHORS_EVEN,
            _ => ChannelTypeName::UNKNOWN,
        }
    }
}

impl From<ChannelTypeName> for i32 {
    fn from(value: ChannelTypeName) -> Self {
        match value {
            ChannelTypeName::STATIC_REMOTEKEY_EVEN => 0,
            ChannelTypeName::ANCHOR_OUTPUTS_EVEN => 1,
            ChannelTypeName::ANCHORS_ZERO_FEE_HTLC_TX_EVEN => 2,
            ChannelTypeName::SCID_ALIAS_EVEN => 3,
            ChannelTypeName::ZEROCONF_EVEN => 4,
            ChannelTypeName::ANCHORS_EVEN => 5,
            ChannelTypeName::UNKNOWN => 6,
        }
    }
}

impl Display for ChannelTypeName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelTypeName::STATIC_REMOTEKEY_EVEN => write!(f, "STATIC_REMOTEKEY_EVEN"),
            ChannelTypeName::ANCHOR_OUTPUTS_EVEN => write!(f, "ANCHOR_OUTPUTS_EVEN"),
            ChannelTypeName::ANCHORS_ZERO_FEE_HTLC_TX_EVEN => {
                write!(f, "ANCHORS_ZERO_FEE_HTLC_TX_EVEN")
            }
            ChannelTypeName::SCID_ALIAS_EVEN => write!(f, "SCID_ALIAS_EVEN"),
            ChannelTypeName::ZEROCONF_EVEN => write!(f, "ZEROCONF_EVEN"),
            ChannelTypeName::ANCHORS_EVEN => write!(f, "ANCHORS_EVEN"),
            ChannelTypeName::UNKNOWN => write!(f, "UNKNOWN"),
        }
    }
}

impl TryFrom<i32> for HtlcState {
    type Error = crate::Error;

    fn try_from(value: i32) -> std::result::Result<Self, Self::Error> {
        match value {
            0 => Ok(HtlcState::SENT_ADD_HTLC),
            1 => Ok(HtlcState::SENT_ADD_COMMIT),
            2 => Ok(HtlcState::RCVD_ADD_REVOCATION),
            3 => Ok(HtlcState::RCVD_ADD_ACK_COMMIT),
            4 => Ok(HtlcState::SENT_ADD_ACK_REVOCATION),
            5 => Ok(HtlcState::RCVD_ADD_ACK_REVOCATION),
            6 => Ok(HtlcState::RCVD_REMOVE_HTLC),
            7 => Ok(HtlcState::RCVD_REMOVE_COMMIT),
            8 => Ok(HtlcState::SENT_REMOVE_REVOCATION),
            9 => Ok(HtlcState::SENT_REMOVE_ACK_COMMIT),
            10 => Ok(HtlcState::RCVD_REMOVE_ACK_REVOCATION),
            11 => Ok(HtlcState::RCVD_ADD_HTLC),
            12 => Ok(HtlcState::RCVD_ADD_COMMIT),
            13 => Ok(HtlcState::SENT_ADD_REVOCATION),
            14 => Ok(HtlcState::SENT_ADD_ACK_COMMIT),
            15 => Ok(HtlcState::SENT_REMOVE_HTLC),
            16 => Ok(HtlcState::SENT_REMOVE_COMMIT),
            17 => Ok(HtlcState::RCVD_REMOVE_REVOCATION),
            18 => Ok(HtlcState::RCVD_REMOVE_ACK_COMMIT),
            19 => Ok(HtlcState::SENT_REMOVE_ACK_REVOCATION),
            n => Err(anyhow!("Unmapped HtlcState variant: {}", n)),
        }
    }
}

impl Display for HtlcState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            HtlcState::SENT_ADD_HTLC => write!(f, "SENT_ADD_HTLC"),
            HtlcState::SENT_ADD_COMMIT => write!(f, "SENT_ADD_COMMIT"),
            HtlcState::RCVD_ADD_REVOCATION => write!(f, "RCVD_ADD_REVOCATION"),
            HtlcState::RCVD_ADD_ACK_COMMIT => write!(f, "RCVD_ADD_ACK_COMMIT"),
            HtlcState::SENT_ADD_ACK_REVOCATION => write!(f, "SENT_ADD_ACK_REVOCATION"),
            HtlcState::RCVD_ADD_ACK_REVOCATION => write!(f, "RCVD_ADD_ACK_REVOCATION"),
            HtlcState::RCVD_REMOVE_HTLC => write!(f, "RCVD_REMOVE_HTLC"),
            HtlcState::RCVD_REMOVE_COMMIT => write!(f, "RCVD_REMOVE_COMMIT"),
            HtlcState::SENT_REMOVE_REVOCATION => write!(f, "SENT_REMOVE_REVOCATION"),
            HtlcState::SENT_REMOVE_ACK_COMMIT => write!(f, "SENT_REMOVE_ACK_COMMIT"),
            HtlcState::RCVD_REMOVE_ACK_REVOCATION => write!(f, "RCVD_REMOVE_ACK_REVOCATION"),
            HtlcState::RCVD_ADD_HTLC => write!(f, "RCVD_ADD_HTLC"),
            HtlcState::RCVD_ADD_COMMIT => write!(f, "RCVD_ADD_COMMIT"),
            HtlcState::SENT_ADD_REVOCATION => write!(f, "SENT_ADD_REVOCATION"),
            HtlcState::SENT_ADD_ACK_COMMIT => write!(f, "SENT_ADD_ACK_COMMIT"),
            HtlcState::SENT_REMOVE_HTLC => write!(f, "SENT_REMOVE_HTLC"),
            HtlcState::SENT_REMOVE_COMMIT => write!(f, "SENT_REMOVE_COMMIT"),
            HtlcState::RCVD_REMOVE_REVOCATION => write!(f, "RCVD_REMOVE_REVOCATION"),
            HtlcState::RCVD_REMOVE_ACK_COMMIT => write!(f, "RCVD_REMOVE_ACK_COMMIT"),
            HtlcState::SENT_REMOVE_ACK_REVOCATION => write!(f, "SENT_REMOVE_ACK_REVOCATION"),
        }
    }
}

impl Display for AmountOrAny {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AmountOrAny::Amount(a) => write!(f, "{}msat", a.msat),
            AmountOrAny::Any => write!(f, "any"),
        }
    }
}

impl Serialize for AmountOrAny {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            AmountOrAny::Amount(a) => serializer.serialize_u64(a.msat),
            AmountOrAny::Any => serializer.serialize_str("any"),
        }
    }
}

impl<'de> Deserialize<'de> for AmountOrAny {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AmountOrAnyVisitor;

        impl<'de> serde::de::Visitor<'de> for AmountOrAnyVisitor {
            type Value = AmountOrAny;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("an unsigned integer amount or \"any\"")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(AmountOrAny::Amount(Amount::from_msat(v)))
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if s.eq_ignore_ascii_case("any") {
                    Ok(AmountOrAny::Any)
                } else {
                    let v = s
                        .parse::<u64>()
                        .map_err(|_| E::custom("could not parse amount"))?;
                    Ok(AmountOrAny::Amount(Amount::from_msat(v)))
                }
            }
        }

        deserializer.deserialize_any(AmountOrAnyVisitor)
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum Feerate {
    Slow,
    Normal,
    Urgent,
    PerKb(u32),
    PerKw(u32),
}

impl TryFrom<&str> for Feerate {
    type Error = Error;
    fn try_from(s: &str) -> Result<Feerate> {
        if s.eq_ignore_ascii_case("slow") {
            return Ok(Feerate::Slow);
        } else if s.eq_ignore_ascii_case("normal") {
            return Ok(Feerate::Normal);
        } else if s.eq_ignore_ascii_case("urgent") {
            return Ok(Feerate::Urgent);
        }

        let bytes = s.as_bytes();
        if bytes.len() > 5 {
            let split = bytes.len() - 5;
            let suffix = &bytes[split..];
            let parse_rate = |num_str: &str| -> Result<u32> {
                if !num_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(anyhow!("Unable to parse feerate from string: {}", s));
                }
                num_str
                    .parse::<u32>()
                    .with_context(|| format!("Unable to parse feerate from string: {}", s))
            };
            if suffix.eq_ignore_ascii_case(b"perkw") {
                return Ok(Feerate::PerKw(parse_rate(&s[..split])?));
            } else if suffix.eq_ignore_ascii_case(b"perkb") {
                return Ok(Feerate::PerKb(parse_rate(&s[..split])?));
            }
        }

        Err(anyhow!("Unable to parse feerate from string: {}", s))
    }
}

impl Display for Feerate {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Feerate::Slow => f.write_str("slow"),
            Feerate::Normal => f.write_str("normal"),
            Feerate::Urgent => f.write_str("urgent"),
            Feerate::PerKb(v) => write!(f, "{}perkb", v),
            Feerate::PerKw(v) => write!(f, "{}perkw", v),
        }
    }
}

impl From<&Feerate> for String {
    fn from(f: &Feerate) -> String {
        f.to_string()
    }
}

impl<'de> Deserialize<'de> for Feerate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FeerateVisitor;

        impl<'de> serde::de::Visitor<'de> for FeerateVisitor {
            type Value = Feerate;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a feerate string")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Feerate::try_from(s).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(FeerateVisitor)
    }
}

impl Serialize for Feerate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod test {
    use crate::model::responses::FundchannelResponse;

    use super::*;

    #[test]
    fn test_channel_type_name_unknown() {
        // A name we do not know must not fail the whole response.
        let names: Vec<ChannelTypeName> =
            serde_json::from_str(r#"["anchors/even", "some_future_type/even"]"#).unwrap();
        assert!(matches!(names[0], ChannelTypeName::ANCHORS_EVEN));
        assert!(matches!(names[1], ChannelTypeName::UNKNOWN));
        assert_eq!(i32::from(names[1]), 6);
        assert!(matches!(ChannelTypeName::from(6), ChannelTypeName::UNKNOWN));
        assert!(matches!(ChannelTypeName::from(99), ChannelTypeName::UNKNOWN));
    }

    #[test]
    fn test_short_channel_id_from_str() {
        let scid = ShortChannelId::from_str("16777215x16777215x65535").unwrap();
        assert_eq!(scid.block(), 0xFFFFFF);
        assert_eq!(scid.txindex(), 0xFFFFFF);
        assert_eq!(scid.outnum(), 0xFFFF);
        assert_eq!(scid.to_string(), "16777215x16777215x65535");

        let scid = ShortChannelId::from_str("1x2x3").unwrap();
        assert_eq!((scid.block(), scid.txindex(), scid.outnum()), (1, 2, 3));

        // Out of range elements used to spill into the next field, so
        // e.g. "1x0x65536" silently parsed as 1x1x0.
        for bad in [
            "16777216x0x0",
            "0x16777216x0",
            "1x0x65536",
            "1x2",
            "1x2x3x4",
            "1xax3",
        ] {
            assert!(ShortChannelId::from_str(bad).is_err(), "{} parsed", bad);
        }
    }

    #[test]
    fn test_short_channel_id_dir_from_str() {
        let d0 = ShortChannelIdDir::from_str("1x2x3/0").unwrap();
        assert_eq!(d0.short_channel_id.to_string(), "1x2x3");
        assert_eq!(d0.direction, 0);

        let d1 = ShortChannelIdDir::from_str("1x2x3/1").unwrap();
        assert_eq!(d1.direction, 1);

        for bad in ["1x2x3", "1x2x3/2", "1x2x3/-1", "1x2x3/0/1", "1x2x3/a"] {
            assert!(ShortChannelIdDir::from_str(bad).is_err(), "{} parsed", bad);
        }
    }

    #[test]
    fn test_htlc_state_try_from_i32() {
        assert_eq!(HtlcState::try_from(0).unwrap(), HtlcState::SENT_ADD_HTLC);
        assert_eq!(
            HtlcState::try_from(19).unwrap(),
            HtlcState::SENT_REMOVE_ACK_REVOCATION
        );
        assert!(HtlcState::try_from(-1).is_err());
        assert!(HtlcState::try_from(20).is_err());
    }

    #[test]
    fn test_amount_serde() {
        #[derive(Serialize, PartialEq, Debug, Deserialize)]
        struct T {
            amount: Amount,
        }

        let tests = vec![
            ("{\"amount\": 10}", Amount { msat: 10 }, 10),
            ("{\"amount\": 42000}", Amount { msat: 42_000 }, 42000),
            (
                "{\"amount\": 3133700000000000}",
                Amount {
                    msat: 3_133_700_000_000_000,
                },
                3133700000000000,
            ),
        ];

        for (req, res, s) in tests.into_iter() {
            println!("{:?} {:?}", req, res);
            let parsed: T = serde_json::from_str(req).unwrap();
            assert_eq!(res, parsed.amount);

            let serialized: u64 = parsed.amount.into();
            assert_eq!(s, serialized);
        }
    }

    #[test]
    fn test_amount_all_any() {
        let t = r#"{"any": "any", "all": "all", "not_any": 42, "not_all": 31337}"#;

        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct T {
            all: AmountOrAll,
            not_all: AmountOrAll,
            any: AmountOrAny,
            not_any: AmountOrAny,
        }

        let parsed: T = serde_json::from_str(t).unwrap();

        let expected = T {
            all: AmountOrAll::All,
            any: AmountOrAny::Any,
            not_all: AmountOrAll::Amount(Amount { msat: 31337 }),
            not_any: AmountOrAny::Amount(Amount { msat: 42 }),
        };
        assert_eq!(expected, parsed);

        let serialized: String = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            serialized,
            r#"{"all":"all","not_all":31337,"any":"any","not_any":42}"#
        );
    }

    #[test]
    fn test_parse_feerate() {
        let tests = vec![
            ("slow", Feerate::Slow),
            ("normal", Feerate::Normal),
            ("urgent", Feerate::Urgent),
            ("12345perkb", Feerate::PerKb(12345)),
            ("54321perkw", Feerate::PerKw(54321)),
            ("4294967295perkw", Feerate::PerKw(u32::MAX)),
        ];

        for (input, output) in tests.into_iter() {
            let parsed: Feerate = input.try_into().unwrap();
            assert_eq!(parsed, output);
            let serialized: String = (&parsed).into();
            assert_eq!(serialized, input);
        }

        assert_eq!(Feerate::try_from("SLOW").unwrap(), Feerate::Slow);
        assert_eq!(Feerate::try_from("100PerKW").unwrap(), Feerate::PerKw(100));

        for bad in [
            "",
            "perkw",
            "perkb",
            "abcperkb",
            "-500perkw",
            "+500perkw",
            "123garbageperkw",
            "4294967296perkw",
            "99999999999perkb",
            "🚀perkw",
            "ééé",
        ] {
            assert!(
                Feerate::try_from(bad).is_err(),
                "expected error for {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_parse_output_desc() {
        let a = r#"{"address":1234}"#;
        let od = serde_json::from_str(a).unwrap();

        assert_eq!(
            OutputDesc {
                address: "address".to_string(),
                amount: Amount { msat: 1234 }
            },
            od
        );
        let serialized: String = serde_json::to_string(&od).unwrap();
        assert_eq!(a, serialized);

        assert!(serde_json::from_str::<OutputDesc>(r#"{}"#).is_err());
        assert!(serde_json::from_str::<OutputDesc>(r#"{"a":1,"b":2}"#).is_err());
    }

    #[test]
    fn tlvstream() {
        let stream = TlvStream {
            entries: vec![
                TlvEntry {
                    typ: 31337,
                    value: vec![1, 2, 3, 4, 5],
                },
                TlvEntry {
                    typ: 42,
                    value: vec![],
                },
            ],
        };

        let res = serde_json::to_string(&stream).unwrap();
        assert_eq!(res, "{\"31337\":\"0102030405\",\"42\":\"\"}");

        // Deserialization sorts numerically ascending by `typ` (BOLT 1) rather than
        // HashMap random order or lexicographical key order ("10" < "2").
        let parsed: TlvStream =
            serde_json::from_str(r#"{"31337":"0102030405","10":"0a","2":"02","42":""}"#).unwrap();
        let types: Vec<u64> = parsed.entries.iter().map(|e| e.typ).collect();
        assert_eq!(types, vec![2, 10, 42, 31337]);
        assert_eq!(parsed.entries[0].value, vec![0x02]);
        assert_eq!(parsed.entries[1].value, vec![0x0a]);
        assert_eq!(parsed.entries[2].value, Vec::<u8>::new());
        assert_eq!(parsed.entries[3].value, vec![1, 2, 3, 4, 5]);

        let empty: TlvStream = serde_json::from_str("{}").unwrap();
        assert!(empty.entries.is_empty());

        for bad in [
            r#"{"42":"zzzz"}"#,
            r#"{"42":"abc"}"#,
            r#"{"42":"01","42":"02"}"#,
        ] {
            assert!(
                serde_json::from_str::<TlvStream>(bad).is_err(),
                "expected error for {}",
                bad
            );
        }
    }

    #[test]
    fn test_fundchannel() {
        let r = serde_json::json!({
            "tx": "0000000000000000000000000000000000000000000000000000000000000000",
            "txid": "0000000000000000000000000000000000000000000000000000000000000000",
            "outnum": 0,
            "channel_id": "0000000000000000000000000000000000000000000000000000000000000000",
            "channel_type": {
        "bits": [1, 3, 5],
        "names": [
                    "static_remotekey/even",
                    "anchor_outputs/even",
                    "anchors_zero_fee_htlc_tx/even",
                    "scid_alias/even",
                    "zeroconf/even"
        ]
            },
        "close_to": "bc1qd23gerv2mn0qdecrmulsjsmkv8lz6t6m0770tg",
        "mindepth": 1,
        });

        let p: FundchannelResponse = serde_json::from_value(r).unwrap();
        assert_eq!(p.channel_type.bits, vec![1, 3, 5]);
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn test_amount_arithmetic() {
        let a = Amount { msat: 10 };
        let b = Amount { msat: 100 };
        let c = a + b;
        assert_eq!(c, Amount { msat: 110 });
        let d = b - a;
        assert_eq!(d, Amount { msat: 90 });
        let e = a.checked_sub(b);
        assert_eq!(e, None);
        let f = b.checked_sub(a);
        assert_eq!(f, Some(Amount { msat: 90 }));
        let g = a.checked_add(b);
        assert_eq!(g, Some(Amount { msat: 110 }));
        let h = b.checked_add(a);
        assert_eq!(h, Some(Amount { msat: 110 }));
        let i = Amount { msat: u64::MAX };
        let j = i.checked_add(a);
        assert_eq!(j, None);
    }

    #[test]
    #[should_panic(expected = "attempt to subtract with overflow")]
    fn test_amount_sub_overflow() {
        let a = Amount { msat: 1 };
        let _ = a - Amount { msat: 2 };
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn test_amount_add_overflow() {
        let a = Amount { msat: u64::MAX };
        let _ = a + Amount { msat: 1 };
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn test_interunit_arithmetic() {
        let a = Amount { msat: 1000 };
        let b = AmountSat { sat: 10 };
        let c = a + Amount::from(b);
        assert_eq!(c, Amount { msat: 11000 });
        let d = b + AmountSat::try_from(a).unwrap();
        assert_eq!(d, AmountSat { sat: 11 });
        let e = Amount::from(b) - a;
        assert_eq!(e, Amount { msat: 9000 });
        let f = b - AmountSat::try_from(a).unwrap();
        assert_eq!(f, AmountSat { sat: 9 });
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct OutputDesc {
    pub address: String,
    pub amount: Amount,
}

impl<'de> Deserialize<'de> for OutputDesc {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OutputDescVisitor;

        impl<'de> serde::de::Visitor<'de> for OutputDescVisitor {
            type Value = OutputDesc;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a single-entry map of address to amount")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let (address, amount) = map
                    .next_entry::<String, Amount>()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                if map.next_entry::<String, Amount>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "OutputDesc must contain exactly one entry",
                    ));
                }
                Ok(OutputDesc { address, amount })
            }
        }

        deserializer.deserialize_map(OutputDescVisitor)
    }
}

impl Serialize for OutputDesc {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_key(&self.address)?;
        map.serialize_value(&self.amount)?;
        map.end()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Routehop {
    pub id: PublicKey,
    pub scid: ShortChannelId,
    pub feebase: Amount,
    pub feeprop: u32,
    pub expirydelta: u16,
}

#[derive(Clone, Debug)]
pub struct Routehint {
    pub hops: Vec<Routehop>,
}

#[derive(Clone, Debug)]
pub struct RoutehintList {
    pub hints: Vec<Routehint>,
}

use serde::ser::SerializeSeq;

impl Serialize for Routehint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.hops.len()))?;
        for e in self.hops.iter() {
            seq.serialize_element(e)?;
        }
        seq.end()
    }
}

impl Serialize for RoutehintList {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.hints.len()))?;
        for e in self.hints.iter() {
            seq.serialize_element(e)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for RoutehintList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hints: Vec<Routehint> = Vec::deserialize(deserializer)?;

        Ok(RoutehintList { hints })
    }
}

impl<'de> Deserialize<'de> for Routehint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hops: Vec<Routehop> = Vec::deserialize(deserializer)?;

        Ok(Routehint { hops })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecodeRoutehop {
    pub pubkey: PublicKey,
    pub short_channel_id: ShortChannelId,
    pub fee_base_msat: Amount,
    pub fee_proportional_millionths: u32,
    pub cltv_expiry_delta: u16,
}

#[derive(Clone, Debug)]
pub struct DecodeRoutehint {
    pub hops: Vec<DecodeRoutehop>,
}

#[derive(Clone, Debug)]
pub struct DecodeRoutehintList {
    pub hints: Vec<DecodeRoutehint>,
}

impl Serialize for DecodeRoutehint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.hops.len()))?;
        for e in self.hops.iter() {
            seq.serialize_element(e)?;
        }
        seq.end()
    }
}

impl Serialize for DecodeRoutehintList {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.hints.len()))?;
        for e in self.hints.iter() {
            seq.serialize_element(e)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for DecodeRoutehintList {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hints: Vec<DecodeRoutehint> = Vec::deserialize(deserializer)?;

        Ok(DecodeRoutehintList { hints })
    }
}

impl<'de> Deserialize<'de> for DecodeRoutehint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hops: Vec<DecodeRoutehop> = Vec::deserialize(deserializer)?;

        Ok(DecodeRoutehint { hops })
    }
}

/// An error returned by the lightningd RPC consisting of a code and a
/// message
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RpcError {
    pub code: Option<i32>,
    pub message: String,
    pub data: Option<Value>,
}

impl Display for RpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if let Some(code) = self.code {
            write!(f, "Error code {}: {}", code, self.message)
        } else {
            write!(f, "Error: {}", self.message)
        }
    }
}

impl std::error::Error for RpcError {}

#[derive(Clone, Debug)]
pub struct TlvEntry {
    pub typ: u64,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TlvStream {
    pub entries: Vec<TlvEntry>,
}

impl<'de> Deserialize<'de> for TlvStream {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TlvStreamVisitor;

        impl<'de> serde::de::Visitor<'de> for TlvStreamVisitor {
            type Value = TlvStream;

            fn expecting(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of TLV type numbers to hex-encoded values")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((typ, hex_val)) = map.next_entry::<u64, String>()? {
                    let value = hex::decode(&hex_val).map_err(|e| {
                        serde::de::Error::custom(format!("Invalid hex for TLV type {}: {}", typ, e))
                    })?;
                    entries.push(TlvEntry { typ, value });
                }
                entries.sort_by_key(|e| e.typ);
                if let Some(dup) = entries.windows(2).find(|w| w[0].typ == w[1].typ) {
                    return Err(serde::de::Error::custom(format!(
                        "Duplicate TLV type {}",
                        dup[0].typ
                    )));
                }
                Ok(TlvStream { entries })
            }
        }

        deserializer.deserialize_map(TlvStreamVisitor)
    }
}

impl Serialize for TlvStream {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(self.entries.len()))?;
        for e in &self.entries {
            map.serialize_key(&e.typ)?;
            map.serialize_value(&hex::encode(&e.value))?;
        }
        map.end()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum JsonObjectOrArray {
    Object(serde_json::Map<String, Value>),
    Array(Vec<Value>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum JsonScalar {
    String(String),
    Number(serde_json::Number),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ProofField {
    Name(String),
    Number(u64),
}
