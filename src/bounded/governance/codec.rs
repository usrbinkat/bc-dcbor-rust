//! Consumer serialization ownership over the existing codec and accounting core.

use super::{Cancellation, Ceilings, GovernedPermit, LimitRefusal, OperationBudget};
use crate::ByteString;
use crate::bounded::decode::construction::TypedValue;
use crate::bounded::decode::construction::in_place::Transferable;
use crate::bounded::decode::{self, DecodeError};
use crate::bounded::{self, BoundedError, Schema, WriteWork};

/// A type constructible and reclaimable by governed decoding.
///
/// Implementations follow automatically from the codec's construction traits,
/// including derived bindings. This trait adds no second decoding contract.
pub trait Decodable: Transferable<OperationBudget> + 'static {}

impl<T: Transferable<OperationBudget> + 'static> Decodable for T {}

/// Canonical bytes owning their governed allocation until destruction.
///
/// Borrow bytes for hashing, transmission or persistence. Ownership cannot be
/// separated from the reservation, and destruction releases both together.
pub struct Encoded {
    inner: bounded::Encoded<GovernedPermit>,
}

impl AsRef<[u8]> for Encoded {
    fn as_ref(&self) -> &[u8] {
        self.inner.as_ref()
    }
}

impl core::fmt::Debug for Encoded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encoded")
            .field("len", &self.as_ref().len())
            .finish_non_exhaustive()
    }
}

/// A typed value owning its input, construction and reclamation scope.
///
/// The value may outlive the serialization scope that constructed it. Its
/// destructor uses the codec's terminal cleanup, including after cancellation.
/// Domain validation borrows [`Self::value`]; a validated application wrapper
/// retains this owner. Validation itself is application work, outside codec
/// accounting. An application may share the complete owner with `Arc`; that
/// control block is application storage.
///
/// Mutation cannot replace storage behind the retained custody:
///
/// ```compile_fail
/// use dcbor::bounded::governance::Decoded;
/// fn replace(decoded: &mut Decoded<String>) {
///     decoded.value_mut().clear();
/// }
/// ```
///
/// Nor can the value be extracted from its cleanup owner:
///
/// ```compile_fail
/// use dcbor::bounded::governance::Decoded;
/// fn extract(decoded: Decoded<String>) -> String {
///     decoded.into_inner()
/// }
/// ```
pub struct Decoded<T: Decodable> {
    inner: TypedValue<'static, ByteString, T, OperationBudget>,
}

impl<T: Decodable> Decoded<T> {
    /// Borrow the value while its storage ownership remains attached.
    pub fn value(&self) -> &T {
        self.inner.value()
    }
}

impl<T: Decodable + core::fmt::Debug> core::fmt::Debug for Decoded<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Decoded").field(self.value()).finish()
    }
}

/// Observed codec usage, without exposing accounting or permit machinery.
///
/// Cleanup is included in `work` but does not consume foreground authority.
/// Released storage does not refund `requested`. Components are sampled
/// independently; cross-thread destruction may advance cleanup and release
/// storage during observation. Read after joining workers for settled totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub work: WriteWork,
    pub cleanup: WriteWork,
    pub requested: u64,
    pub live: u64,
    pub peak: u64,
}

/// A serialization scope with one immutable lifetime authorization.
///
/// Every call uses the same accounting authority. Encoding, decoding and their
/// cleanup are library operations; callers neither implement budget traits nor
/// calculate admission costs. Results retain their allocation ownership when
/// this scope ends. The scope is driven by one worker at a time, while other
/// scopes of its governor may run concurrently.
pub struct Serialization {
    budget: OperationBudget,
}

impl Serialization {
    pub(super) fn new(mut budget: OperationBudget) -> Self {
        budget.unscheduled();
        budget.contention = super::Contention::Wait;
        Self { budget }
    }

    /// Encode using this scope's remaining authority and its group's policy.
    ///
    /// # Errors
    ///
    /// Returns codec or policy failure. Partial output is released; work already
    /// consumed remains charged. Contention waits at the uncommitted admission,
    /// preserving the codec's state; no codec call is restarted.
    pub fn encode<T: Schema + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<Encoded, BoundedError<LimitRefusal>> {
        bounded::encode(value, &mut self.budget).map(|inner| Encoded { inner })
    }

    /// Decode under the type's wire profile using this scope's remaining authority.
    ///
    /// # Errors
    ///
    /// Returns invalid-input, construction or policy failure. The engine
    /// releases partial construction before returning; successful output owns
    /// its input independently of the borrowed `input`.
    pub fn decode<T: Decodable>(
        &mut self,
        input: &[u8],
    ) -> Result<Decoded<T>, DecodeError<LimitRefusal>> {
        decode::decode_typed(input, &mut self.budget).map(|inner| Decoded { inner })
    }

    /// The lifetime ceilings selected when this scope was created.
    pub fn ceilings(&self) -> Ceilings {
        self.budget.ceilings()
    }

    /// Observe this scope's work and storage, including its results' cleanup.
    pub fn usage(&self) -> Usage {
        Usage {
            work: self.budget.used(),
            cleanup: self.budget.cleanup_used(),
            requested: self.budget.requested_bytes(),
            live: self.budget.live_bytes(),
            peak: self.budget.peak_bytes(),
        }
    }

    /// Cancel this scope's foreground operations from any thread.
    pub fn cancellation(&self) -> Cancellation {
        self.budget.cancellation()
    }

    /// Tighten this scope's foreground deadline; cleanup remains authorized.
    ///
    /// A later instant cannot extend an existing deadline.
    #[cfg(feature = "std")]
    pub fn deadline(&mut self, at: std::time::Instant) {
        let at = self.budget.deadline.map_or(at, |current| current.min(at));
        self.budget.deadline(Some(at));
    }
}
