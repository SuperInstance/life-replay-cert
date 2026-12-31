//! Claim classes, the re-derived verdict, and the two-number rate.

use honest_core::{Cert, Value};

/// The claim class the replay earns from its evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimClass {
    /// Every launch and the CPU oracle agreed bit for bit on the chain.
    BitIdentical,
    /// The observations agree only within a measured bound.
    BoundedAgreement,
}

impl ClaimClass {
    /// The wire name of the class.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BitIdentical => "bit-identical",
            Self::BoundedAgreement => "bounded-agreement",
        }
    }
}

impl core::fmt::Display for ClaimClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A count paired with the count it is a count of.
///
/// A rate without its denominator is a claim, not a measurement: "0
/// divergent launches" says nothing until the reader knows how many
/// launches ran. This type makes the denominator impossible to drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rate {
    numerator: u64,
    denominator: u64,
}

impl Rate {
    /// A rate of {@code numerator} out of {@code denominator}.
    pub const fn new(numerator: u64, denominator: u64) -> Self {
        Self {
            numerator,
            denominator,
        }
    }

    /// The counted part.
    pub const fn numerator(self) -> u64 {
        self.numerator
    }

    /// The population the count was taken from.
    pub const fn denominator(self) -> u64 {
        self.denominator
    }

    /// The rate as {@code numerator/denominator}.
    pub fn as_ratio(self) -> String {
        format!("{}/{}", self.numerator, self.denominator)
    }

    /// The rate as a typed bound, for a refusal that names what decided it.
    pub fn as_value(self) -> Option<Value> {
        Value::ratio(self.numerator as i64, self.denominator)
    }
}

impl core::fmt::Display for Rate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} of {}", self.numerator, self.denominator)
    }
}

/// What the verifier re-derived about the replay arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmDerivation {
    /// The arm's name.
    pub arm: String,
    /// The class the observations support.
    pub class: ClaimClass,
    /// How many launch observations the arm carries.
    pub launches: u64,
    /// How many device records the arm carries, oracle included.
    pub records: u64,
    /// How many distinct chain images the arm's records hold.
    pub distinct: u64,
    /// How many launch observations departed from the reference chain.
    pub divergent: Rate,
}

impl ArmDerivation {
    /// The bound that decided this arm, as a typed certificate.
    pub fn divergence_certificate(&self) -> Option<Cert> {
        self.divergent
            .as_value()
            .map(|value| Cert::new("life-replay-cert/divergent-launches", "launches", value))
    }
}

/// What the verifier re-derived about the certificate as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derivation {
    /// The device the certificate names.
    pub device: String,
    /// The class the evidence supports for the replayed chain.
    pub claim_class: ClaimClass,
    /// How many session receipts are GPU-certified by the chain match.
    pub receipts_gpu_certified: u64,
    /// Whether the CPU-only eval is (wrongly) claimed as GPU-measured.
    pub eval_gpu_certified: bool,
    /// The re-derived verdict of the replay arm.
    pub arm: ArmDerivation,
    /// Human-readable notes, every measured bound with its denominator.
    pub notes: Vec<String>,
}
