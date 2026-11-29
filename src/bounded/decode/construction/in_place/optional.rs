//! Native options publish a completed child from governed temporary storage.
use super::*;
use crate::bounded::decode::construction::reclamation::{Custody, Place, Reduction};
use crate::bounded::decode::construction::stable::{self, Installed, Pending, Ticket};
use crate::sync::{Atomics, Representation};
use core::mem::MaybeUninit;

/// Construction, completed temporary ownership, publication, and reclamation
/// are distinct phases. Only Published and Complete contain a native Some.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// Metadata acquired; the cleanup projection slot is not yet initialized.
    Initializing,
    Empty,
    Child,
    Ready,
    Published,
    Complete,
    Absent,
    /// The payload's cleanup under way: entered by the first cleanup unit
    /// the payload completes without finishing, so no build reaches a
    /// payload being cleaned up.
    Reclaim,
    Release,
}
struct Meta<S, T> {
    child: Session<S>,
    /// Partial cleanup's projection, retained only after the child session
    /// begins reclamation. Construction uses the scratch owner directly;
    /// published observations project from the current owner.
    place: MaybeUninit<Option<Place<T>>>,
}

impl<S, T> Representation for Meta<S, T> {
    type In<F: Atomics> = Self;
}

/// Acquisition writes the child session with the permit. A separate admitted
/// unit initializes the cleanup projection, keeping each write within TURN.
const fn contract<S, T, P>() -> stable::Contract<Session<S>, Meta<S, T>, P> {
    stable::Contract::of()
}

/// The construction state of a native `Option` of payload `T`, whose state
/// is `S`, with permits of `P`: whether it was entered as a present map field
/// (`build_present`), so null is not absence; the ticket of its metadata's
/// acquisition while it is pending ([`Ticket`]), whose credit is the
/// operation's; and its metadata once acquired. Only the option's own
/// construction reads or changes it.
pub struct OptionalState<S, T, P> {
    present: bool,
    phase: Phase,
    ticket: Option<Ticket>,
    meta: Option<Installed<Meta<S, T>, P>>,
    scratch: Option<Installed<Scratch<T>, P>>,
}

/// The value is initialized only by the child engine, never by acquisition.
struct Scratch<T>(MaybeUninit<T>);

impl<T> Representation for Scratch<T> {
    type In<F: Atomics> = Self;
}

const fn scratch_contract<T, P>() -> stable::Contract<(), Scratch<T>, P> {
    stable::Contract::of()
}

impl<S, T, P> OptionalState<S, T, P> {
    fn initialize<A: Allocator>(&mut self, a: &mut A) -> BoundedResult<bool, A> {
        if self.phase != Phase::Initializing {
            return Ok(false);
        }
        let meta = self.installed()?;
        sized::<Option<Place<T>>>().admit(a)?;
        meta.place.write(None);
        self.phase = Phase::Empty;
        Ok(true)
    }

    /// The cleanup projection is initialized before any child can start.
    fn child_place<R>(&mut self) -> Result<Option<Place<T>>, BoundedError<R>> {
        if self.phase == Phase::Initializing {
            return Err(BoundedError::PlanMismatch);
        }
        // SAFETY: the separate initialization unit wrote this field.
        Ok(unsafe { *self.installed()?.place.assume_init_ref() })
    }

    /// Reconstruct the unpublished child's location from its current storage
    /// owner. Completed child custody retains no construction projection.
    fn scratch_place<R>(&mut self) -> Result<Place<T>, BoundedError<R>> {
        let scratch = self.scratch.as_mut().ok_or(BoundedError::PlanMismatch)?;
        // SAFETY: the installed block owns aligned storage for Scratch<T>.
        // Projecting MaybeUninit forms no reference to its payload.
        Ok(unsafe {
            scratch
                .place()
                .project(|scratch| core::ptr::addr_of_mut!((*scratch).0).cast::<T>())
        })
    }

    /// The installed metadata, borrowed from the state: released before the
    /// option's place is accessed under the state, the place's custody.
    fn installed<R>(&mut self) -> Result<&mut Meta<S, T>, BoundedError<R>> {
        self.meta
            .as_mut()
            .map(Installed::get)
            .ok_or(BoundedError::PlanMismatch)
    }

    /// Observe through the current owner. Only partial cleanup retains an
    /// inline projection, because its enclosing value may no longer be valid.
    fn observed_child<R>(
        &mut self,
        place: super::super::reclamation::Peek<Option<T>>,
    ) -> Result<Option<super::super::reclamation::Peek<T>>, BoundedError<R>> {
        match self.phase {
            Phase::Child | Phase::Ready => Ok(Some(self.scratch_place()?.observe())),
            Phase::Published | Phase::Complete => {
                // SAFETY: publication initialized Some and cleanup has not
                // begun; shared projection preserves published readers.
                unsafe { place.reach(self, Option::as_ref) }
                    .map(Some)
                    .ok_or(BoundedError::PlanMismatch)
            }
            Phase::Reclaim => self
                .child_place()?
                .map(|child| Some(child.observe()))
                .ok_or(BoundedError::PlanMismatch),
            _ => Ok(None),
        }
    }
}

// SAFETY: construction projections refer to the exclusively owned scratch
// block; completed state retains no destination projection. Sending the
// state transfers the child custody, payload, and both block permits.
unsafe impl<S: Send, T: Send, P: Send> Send for OptionalState<S, T, P> {}
// SAFETY: the state has no `&self` method: its observation takes the
// state's exclusive custody (`Custody::observe` takes `&mut self`), so
// shared access reaches no flag, metadata, child state, payload or permit.
unsafe impl<S, T, P> Sync for OptionalState<S, T, P> {}

/// What a native option's construction holds: whether it was entered as a
/// present map field; then no metadata block, or the block, at a phase,
/// holding the payload's construction state, whose whole observation it
/// carries. Progress alone: an acquisition bound for the block is the root
/// pending's custody (`CustodySink::bound`), never this observation's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OptionalObservation<S> {
    Unallocated {
        present: bool,
    },
    Held {
        present: bool,
        phase: Phase,
        scratch: bool,
        child: SessionObservation<S>,
    },
}

/// The cleanup classes of a native option ([`Reduction`]), `C` its
/// payload's class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum OptionalClass<C> {
    /// No metadata: one unit completes cleanup.
    Unallocated,
    /// The metadata's projection slot is unwritten; release the block alone.
    Initializing,
    /// Nothing written, or `None` written: one unit reaches `Release`.
    Idle,
    /// `Some` written, its payload of class `C` under construction or
    /// complete: the payload's cleanup units, then `Release`.
    Live(C),
    /// The payload reclaimed: the metadata's release completes cleanup.
    Release,
}

// Cleanup reads the metadata's presence and the phase, grouped as above, and
// steps the payload in `Child` and `Complete` alike; whether the option was
// entered as a present field never changes a cleanup unit. The payload's own
// relation is a simulation of its
// cleanup, and the option leaves `Live` exactly when the payload's cleanup
// reports done, so the relation is a simulation of cleanup.
impl<S: Reduction, T, P> Reduction for OptionalState<S, T, P> {
    type Class = (OptionalClass<<Session<S> as Reduction>::Class>, bool);

    fn class(observation: &Self::Observation) -> Self::Class {
        match observation {
            OptionalObservation::Unallocated { .. } => (OptionalClass::Unallocated, false),
            OptionalObservation::Held {
                phase,
                scratch,
                child,
                ..
            } => (
                match phase {
                    Phase::Initializing => OptionalClass::Initializing,
                    Phase::Empty | Phase::Absent => OptionalClass::Idle,
                    Phase::Child
                    | Phase::Ready
                    | Phase::Published
                    | Phase::Complete
                    | Phase::Reclaim => OptionalClass::Live(Session::<S>::class(child)),
                    Phase::Release => OptionalClass::Release,
                },
                *scratch,
            ),
        }
    }
}

impl<S: Custody, T, P> Custody for OptionalState<S, T, P> {
    type Observation = OptionalObservation<S::Observation>;

    fn observe(&mut self) -> Self::Observation {
        let present = self.present;
        let Some(installed) = self.meta.as_mut() else {
            return OptionalObservation::Unallocated { present };
        };
        let meta = installed.get();
        OptionalObservation::Held {
            present,
            phase: self.phase,
            scratch: self.scratch.is_some(),
            child: meta.child.observe(),
        }
    }
}

/// Construction includes temporary storage, atomic publication, and both
/// prepaid block releases. Only metadata remains retained after publication.
const fn cost<S, T, P>(payload: ConstructionCost) -> Option<ConstructionCost> {
    let meta = contract::<S, T, P>();
    let scratch = scratch_contract::<T, P>();
    let entered = cost!(
        cost!(STEP_COST.checked_add(meta.write())).checked_add(sized::<Option<Place<T>>>().bound())
    );
    let written = cost!(
        cost!(sized::<Option<T>>().bound().checked_add(scratch.write())).checked_add(STEP_COST)
    );
    let released = cost!(
        cost!(stable::release_cost::<P>().checked_mul(2)).checked_add(cost!(
            held(meta.block()).checked_add(staged(scratch.block()))
        ))
    );
    let fixed = cost!(cost!(entered.checked_add(written)).checked_add(released));
    ConstructionCost::fixed(fixed).checked_add(cost!(root_cost(payload)))
}

/// The payload's own state, a part of the option's: what the metadata holds.
type Payload<T, A> = <T as Reclaim<A>>::State;

fn metadata<T: Reclaim<A>, A: Allocator>(
    state: &mut OptionalState<Payload<T, A>, T, A::Permit>,
    pending: &mut Pending<A::Origin>,
    a: &mut A,
) -> BoundedResult<(), A> {
    // SAFETY: acquisition initializes the child session. The remaining field
    // is MaybeUninit, valid before initialization and read only after the
    // separately admitted initialize unit writes it.
    unsafe {
        stable::install::<Meta<Payload<T, A>, T>, Session<Payload<T, A>>, A>(
            const { contract::<Payload<T, A>, T, A::Permit>() },
            &mut state.meta,
            pending,
            &mut state.ticket,
            || Session::new(T::INITIAL),
            |meta| core::ptr::addr_of_mut!((*meta).child),
            a,
        )
    }
}

// SAFETY: initial: not present, no ticket, no metadata. state: the metadata
// block, scratch, phase and child state record every resource. Before
// publication the child is in scratch; afterwards it is projected from Some.
// admission: each cleanup unit, the option's and the payload's
// (`reclaim`), is admitted before it runs, a refusal changing nothing.
// cleanup: no assumed Option layout or whole-value destructor is used; the
// payload is reclaimed by its own binding, then the metadata released,
// allocating nothing and never unwinding. done: `Done` once the payload is
// reclaimed and the metadata released, which leaves the state `INITIAL`.
// order: a step after `Done` reports `Done`; the count and observation read
// only the state and the current child location. depth: the payload's
// plus two, one more than its counted dispatches, the census recording the
// margin. count: the payload's remaining plus the option's own units.
unsafe impl<T: InPlace<A>, A: Allocator> Reclaim<A> for Option<T> {
    // Child dispatch plus the publication/cleanup projection frame.
    const DISPATCH_DEPTH: usize = T::DISPATCH_DEPTH.saturating_add(2);
    type State = OptionalState<Payload<T, A>, T, A::Permit>;
    const INITIAL: Self::State = OptionalState {
        present: false,
        phase: Phase::Initializing,
        ticket: None,
        meta: None,
        scratch: None,
    };

    fn reclaim_step(
        mut slot: Slot<'_, Self, Self::State>,
        a: &mut Cleanup<'_, A>,
    ) -> BoundedResult<Reclaimed, A> {
        let (place, state) = slot.parts();
        if state.meta.is_none() {
            STEP.admit(a)?;
            state.present = false;
            // The metadata's acquisition, if pending, had its credit settled
            // at the operation's cleanup entry: the ticket is forgotten.
            state.ticket = None;
            return Ok(Reclaimed::Done);
        }
        let child = match state.phase {
            Phase::Child | Phase::Ready => Some(state.scratch_place()?),
            Phase::Complete | Phase::Published => {
                // SAFETY: publication initialized Some; no cleanup or reader
                // has yet touched its payload. Project from the current owner.
                Some(
                    unsafe { place.reach(state, Option::as_mut) }
                        .ok_or(BoundedError::PlanMismatch)?,
                )
            }
            Phase::Reclaim => Some(state.child_place()?.ok_or(BoundedError::PlanMismatch)?),
            _ => None,
        };
        if let Some(child) = child {
            let meta = state.installed()?;
            // SAFETY: the selected storage is owned by this child's session.
            // The session guards construction, completed custody and cleanup.
            match reclaim::<T, A>(unsafe { Slot::new(child, &mut meta.child) }, a)? {
                Reclaimed::Done => {
                    meta.place.write(None);
                    state.phase = Phase::Release;
                }
                _ => {
                    meta.place.write(Some(child));
                    state.phase = Phase::Reclaim;
                }
            }
            return Ok(Reclaimed::Progress);
        }
        match state.phase {
            Phase::Initializing => {
                // SAFETY: only the metadata header exists; the child session
                // is unbound and the projection slot is never read.
                unsafe { stable::uninstall(&mut state.meta) };
                state.present = false;
                state.ticket = None;
                return Ok(Reclaimed::Done);
            }
            Phase::Empty | Phase::Absent => {
                STEP.admit(a)?;
                state.phase = Phase::Release;
            }
            Phase::Release => {
                if state.scratch.is_some() {
                    // SAFETY: the child was reclaimed or transferred; scratch
                    // owns no initialized resource. Its release is prepaid.
                    unsafe { stable::uninstall(&mut state.scratch) };
                    return Ok(Reclaimed::Progress);
                }
                // SAFETY: the child, if any, has been reclaimed. The
                // metadata's release was paid for by its acquisition.
                unsafe { stable::uninstall(&mut state.meta) };
                state.present = false;
                state.ticket = None;
                state.phase = Phase::Initializing;
                return Ok(Reclaimed::Done);
            }
            Phase::Child | Phase::Ready | Phase::Complete | Phase::Published | Phase::Reclaim => {
                return Err(BoundedError::PlanMismatch);
            }
        }
        Ok(Reclaimed::Progress)
    }

    /// No metadata: one call. Nothing or `None` written: one to `Release`,
    /// one to release. The payload live: its own calls, the last of which
    /// reaches `Release`, then one. `Release`: one.
    fn remaining(mut slot: PeekSlot<'_, Self, Self::State>) -> Option<u64> {
        let (place, state) = slot.parts();
        if state.meta.is_none() {
            return Some(1);
        }
        let child = state
            .observed_child::<core::convert::Infallible>(place)
            .ok()?;
        let scratch_release = u64::from(state.scratch.is_some());
        let phase = state.phase;
        let meta = state.meta.as_mut()?.get();
        if let Some(child) = child {
            // SAFETY: the current owner's child is paired with its session.
            return remaining::<T, A>(unsafe { Slot::new(child, &mut meta.child) })?
                .checked_add(1 + scratch_release);
        }
        match phase {
            Phase::Initializing => Some(1),
            Phase::Empty | Phase::Absent => Some(2 + scratch_release),
            Phase::Release => Some(1 + scratch_release),
            _ => None,
        }
    }

    /// The metadata block's permit, then the payload's own, whenever its
    /// place is kept: a payload built or reclaimed in part reports what it
    /// still holds.
    fn observe_permits(
        mut slot: PeekSlot<'_, Self, Self::State>,
        sink: &mut dyn CustodySink<A::Permit>,
    ) -> PermitsObserved {
        let (place, state) = slot.parts();
        let child = match state.observed_child::<core::convert::Infallible>(place) {
            Ok(child) => child,
            Err(_) => return PermitsObserved::Contended,
        };
        if let Some(scratch) = state.scratch.as_ref() {
            sink.permit(scratch.permit(), None);
        }
        let Some(installed) = state.meta.as_mut() else {
            return PermitsObserved::Complete;
        };
        sink.permit(installed.permit(), None);
        let meta = installed.get();
        match child {
            // SAFETY: the current owner's child is paired with its session.
            Some(child) => {
                observe_permits::<T, A>(unsafe { Slot::new(child, &mut meta.child) }, sink)
            }
            None => PermitsObserved::Complete,
        }
    }
}

// SAFETY: admission: both block acquisitions, child steps and atomic
// publication are admitted before execution. state: Ready retains the
// completed child across refusal; Published transfers custody to Some and
// leaves scratch empty. done: native Option is fully initialized and scratch
// released. escape: no construction pointer escapes. provenance: child
// construction uses stable scratch; completion retires that projection, and
// the InPlace contract permits moving the child with its retained custody.
// order: a build past completion or once cleanup began is refused
// `PlanMismatch`, nothing changed. cost: `cost` of the option's parts plus
// `T::COST`.
unsafe impl<T: InPlace<A>, A: Allocator> InPlace<A> for Option<T> {
    const OPTIONAL: bool = true;

    /// The option's own parts (`cost`) and its payload's.
    const COST: ConstructionCost = crate::const_cost!(cost::<Payload<T, A>, T, A::Permit>(T::COST));
    /// Its payload's: an omitted field or a `null` adds no level and no
    /// text.
    const WIRE: crate::bounded::decode::Options = T::WIRE;

    fn build_present<'b>(
        ctx: BindingContext<'b, '_, '_, '_, Self, A>,
        a: &mut A,
    ) -> ConstructResult<Building<'b, Self>, A> {
        let mut ctx = ctx;
        let mut slot = ctx.slot();
        let state = slot.custody();
        if !state.present {
            STEP.admit(a)?;
            state.present = true;
            return Ok(Building::Progress);
        }
        Self::build_step(ctx, a)
    }
    fn build_absent<'b>(
        ctx: BindingContext<'b, '_, '_, '_, Self, A>,
        a: &mut A,
    ) -> ConstructResult<Building<'b, Self>, A> {
        let assembly = ctx.assembly();
        let (mut slot, pending) = ctx.into_acquiring();
        let (place, state) = slot.parts();
        if state.meta.is_none() {
            metadata::<T, A>(state, pending, a)?;
            return Ok(Building::Progress);
        }
        if state.initialize(a)? {
            return Ok(Building::Progress);
        }
        if state.phase != Phase::Empty {
            return Err(BoundedError::PlanMismatch.into());
        }
        sized::<Self>().admit(a)?;
        // SAFETY: the slot pairs the place with this state, whose phase says
        // nothing is written yet; the write is admitted above.
        unsafe { place.write(state, None) };
        state.phase = Phase::Absent;
        // SAFETY: `None`, the whole value, was written above by an admitted
        // unit, and the phase records it.
        Ok(Building::Done(unsafe { assembly.assemble() }))
    }

    fn build_step<'b>(
        ctx: BindingContext<'b, '_, '_, '_, Self, A>,
        a: &mut A,
    ) -> ConstructResult<Building<'b, Self>, A> {
        let mut ctx = ctx;
        let index = ctx.index();
        let node = ctx.node();
        let assembly = ctx.assembly();
        let (mut slot, pending) = ctx.acquiring();
        let (place, state) = slot.parts();
        let present = state.present;
        if state.meta.is_none() {
            metadata::<T, A>(state, pending, a)?;
            return Ok(Building::Progress);
        }
        if state.initialize(a)? {
            return Ok(Building::Progress);
        }
        match state.phase {
            Phase::Empty => {
                let node = node.ok_or_else(wrong_type)?;
                if !present && matches!(node.kind(), Kind::Null) {
                    sized::<Self>().admit(a)?;
                    // SAFETY: nothing is written yet; the write is admitted.
                    unsafe { place.write(state, None) };
                    state.phase = Phase::Absent;
                    // SAFETY: `None`, the whole value, was written by the
                    // admitted unit above, and the phase records it.
                    return Ok(Building::Done(unsafe { assembly.assemble() }));
                }
                // SAFETY: acquisition initializes only a zero-sized header.
                // The MaybeUninit payload is untouched until child construction.
                unsafe {
                    stable::install(
                        const { scratch_contract::<T, A::Permit>() },
                        &mut state.scratch,
                        pending,
                        &mut state.ticket,
                        || (),
                        |scratch| scratch.cast::<()>(),
                        a,
                    )?;
                }
                state.phase = Phase::Child;
                Ok(Building::Progress)
            }
            Phase::Child => {
                // The payload is a part from the option's own node, the
                // context's index; the option keeps no index of its own. It
                // is built only in `Child`, which a refused or erroring part
                // leaves unchanged and only the payload's `Done` ends;
                // cleanup moves the option out of it with the payload's
                // first completed unit (`reclaim_step`), and every other
                // phase is refused below.
                // SAFETY: the payload's stable scratch place and its own
                // state are held by this option's exclusive custody.
                let payload = unsafe {
                    ctx.part(index, |slot| {
                        let state = slot.into_parts().1;
                        let child = state.scratch_place()?;
                        let meta = state.installed()?;
                        Ok::<_, BoundedError<A::Refusal>>(Slot::new(child, &mut meta.child))
                    })
                }?;
                // The payload's record is verified and consumed by the part
                // entry in this step; its `Done` is the coverage `Complete`
                // records, set right after it and nowhere else.
                if build::<T, A>(payload, a)? == Built::Progress {
                    return Ok(Building::Progress);
                }
                ctx.slot().custody().phase = Phase::Ready;
                Ok(Building::Progress)
            }
            Phase::Ready => {
                let child = state.scratch_place()?;
                let meta = state.installed()?;
                // SAFETY: scratch and destination are disjoint exclusive
                // storage. The metadata keeps the session as Some's child
                // custody after publication; no source slot is used again.
                // Completion and admission are enforced by the shared engine,
                // independently of this option's scheduling phase.
                unsafe {
                    Slot::new(child, &mut meta.child)
                        .completed::<A>()?
                        .transfer::<Present>(place, a)?;
                }
                state.phase = Phase::Published;
                Ok(Building::Progress)
            }
            Phase::Published => {
                // SAFETY: publication transferred the value, leaving scratch
                // resource-free; freeing it does not touch child custody.
                unsafe { stable::uninstall(&mut state.scratch) };
                state.phase = Phase::Complete;
                // SAFETY: the native Some is initialized and owns the child.
                Ok(Building::Done(unsafe { assembly.assemble() }))
            }
            _ => Err(BoundedError::PlanMismatch.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::bounded::decode::decode;
    use crate::bounded::{Budget, Limits};
    use alloc::vec::Vec;
    use core::mem::MaybeUninit;
    use core::ops::ControlFlow;
    use core::ptr::NonNull;

    fn permits<T: InPlace<Limits>>(
        mut slot: PeekSlot<'_, T, Session<T::State>>,
    ) -> Vec<crate::bounded::Identity> {
        let mut permits = Vec::new();
        assert_eq!(
            crate::bounded::permits_of::<Limits>(
                |sink| observe_permits::<T, Limits>(slot.reborrow(), sink),
                &mut |permit| permits.push(permit),
            ),
            PermitsObserved::Complete,
            "an exclusively held value has a complete custody observation"
        );
        permits
    }

    /// Publish, move, invalidate the original location, and reclaim.
    fn relocated<T>(name: &str, wire: &[u8], expected: T)
    where
        T: InPlace<Limits> + PartialEq + core::fmt::Debug,
    {
        let mut parser = Limits::unlimited();
        let document = decode(wire, 8, &mut parser).unwrap();
        let mut a = Limits::unlimited();
        let mut value = MaybeUninit::<Option<T>>::uninit();
        let mut session = Session::new(<Option<T> as Reclaim<Limits>>::INITIAL);
        let mut pending = Pending::new(a.owner().expect("an ordinary family mints an owner"));
        // SAFETY: the test owns the destination and pairs it with its
        // initial session; every access to either is through this slot.
        let mut slot = unsafe { Slot::new(Place::root(NonNull::from(&mut value)), &mut session) };
        let construction = root_cost(<Option<T> as InPlace<Limits>>::COST)
            .unwrap()
            .bound::<core::convert::Infallible>(wire.len() as u64)
            .unwrap();
        crate::bounded::within_steps(name, construction.values, || {
            match build::<Option<T>, Limits>(
                Context::root(&document, slot.reborrow(), &mut pending),
                &mut a,
            )
            .unwrap()
            {
                Built::Done => ControlFlow::Break(()),
                Built::Progress => ControlFlow::Continue(()),
            }
        });
        let (place, built) = slot.parts();
        // SAFETY: construction reported the option written.
        assert_eq!(
            unsafe { place.get(&*built) }.as_ref(),
            Some(&expected),
            "{name}"
        );
        assert!(
            pending.is_idle(),
            "{name}: a completed build left credit pending"
        );
        let held = permits::<Option<T>>(slot.observe());
        let remaining_before = remaining::<Option<T>, Limits>(slot.observe());
        // A completed option must reclaim through its current owner, not
        // through the payload address used during construction. Overwrite
        // the old option so observing that old address cannot accidentally
        // pass by finding an unchanged copy of the payload header.
        let mut destination = MaybeUninit::<Option<T>>::uninit();
        // SAFETY: the destination is disjoint exclusive storage, kept stable
        // until the returned slot finishes cleanup. The source slot is
        // consumed, and the returned session pairs with the destination alone.
        let mut slot = unsafe {
            let to = Place::root(NonNull::from(&mut destination));
            let session = slot
                .completed::<Limits>()
                .unwrap()
                .transfer::<Moved>(to, &mut a)
                .unwrap();
            Slot::new(to, session)
        };
        // The old storage is vacant. Poison it directly so a retained inline
        // projection cannot accidentally observe an unchanged payload header.
        value.write(None);
        assert_eq!(
            permits::<Option<T>>(slot.observe()),
            held,
            "{name}: relocation changed the held permits"
        );
        assert_eq!(
            remaining::<Option<T>, Limits>(slot.observe()),
            remaining_before,
            "{name}: relocation changed the remaining cleanup"
        );
        let declared = remaining::<Option<T>, Limits>(slot.observe())
            .expect("an option's cleanup count fits in u64");
        crate::bounded::within_steps(name, declared, || {
            match reclaim::<Option<T>, Limits>(slot.reborrow(), &mut Cleanup::new(&mut a)).unwrap()
            {
                Reclaimed::Done => ControlFlow::Break(()),
                _ => ControlFlow::Continue(()),
            }
        });
        assert_eq!(a.live_bytes(), 0, "{name}");
    }

    #[test]
    fn completed_options_reclaim_after_relocation() {
        relocated::<Vec<u64>>("an option of a vector", &[0x81, 0x07], Vec::from([7]));
        relocated::<crate::ByteString>(
            "an option of a byte string",
            &[0x42, 0x01, 0x02],
            crate::ByteString::from(Vec::from([1u8, 2])),
        );
        relocated::<Option<Vec<u64>>>("nested options", &[0x81, 0x07], Some(Vec::from([7])));
        relocated::<[u64; 0]>("zero-sized child", &[0x80], []);
        relocated::<[u64; 4]>("inline array child", &[0x84, 0, 1, 2, 3], [0, 1, 2, 3]);
        relocated::<[Vec<u64>; 2]>(
            "inline array of owned children",
            &[0x82, 0x81, 0x07, 0x81, 0x08],
            [Vec::from([7]), Vec::from([8])],
        );
    }

    #[cfg(feature = "custom-std-collections")]
    #[test]
    fn completed_tree_children_reclaim_after_relocation() {
        relocated::<alloc::collections::BTreeMap<u64, Vec<u64>>>(
            "tree with owned values",
            &[0xa2, 0, 0x81, 7, 1, 0x81, 8],
            alloc::collections::BTreeMap::from([(0, Vec::from([7])), (1, Vec::from([8]))]),
        );
    }

    #[cfg(feature = "derive")]
    #[test]
    fn derived_children_reclaim_through_the_relocated_owner() {
        #[derive(crate::CBORBoundedDecodable, Debug, PartialEq)]
        #[cbor(closed)]
        struct Record {
            #[cbor(n = 0)]
            left: Vec<u64>,
            #[cbor(n = 1)]
            right: Option<Vec<u64>>,
        }

        #[derive(crate::CBORBoundedDecodable, Debug, PartialEq)]
        struct Wrapped(Record);

        #[derive(crate::CBORBoundedDecodable, Debug, PartialEq)]
        #[repr(u8)]
        enum Choice {
            #[cbor(n = 0)]
            Empty,
            #[cbor(n = 1)]
            Values(Vec<u64>),
        }

        let record = || Record {
            left: Vec::from([7]),
            right: Some(Vec::from([8])),
        };
        let wire = [0xa2, 0, 0x81, 7, 1, 0x81, 8];
        relocated("derived record with owned fields", &wire, record());
        relocated(
            "derived newtype with owned fields",
            &wire,
            Wrapped(record()),
        );
        relocated(
            "derived enum with owned payload",
            &[0x82, 1, 0x81, 7],
            Choice::Values(Vec::from([7])),
        );
    }

    #[test]
    fn every_construction_prefix_reclaims_nested_owned_children() {
        use crate::bounded::decode::construction::Standalone;

        type Value = Option<Option<Vec<crate::ByteString>>>;
        let wire = [0x82, 0x42, 1, 2, 0x43, 3, 4, 5];
        let mut parser = Limits::unlimited();
        let document = decode(&wire, 8, &mut parser).unwrap();
        let bound = root_cost(<Value as InPlace<Limits>>::COST)
            .unwrap()
            .bound::<core::convert::Infallible>(wire.len() as u64)
            .unwrap();
        let mut reached_completion = false;
        for prefix in 0..=bound.values {
            let mut policy = Limits::unlimited();
            let mut destination = MaybeUninit::<Value>::uninit();
            let mut driver = Standalone::new(&document, &mut destination);
            let mut built = false;
            for _ in 0..prefix {
                if driver.build_step(&mut policy).unwrap() == Built::Done {
                    built = true;
                    break;
                }
            }
            assert_eq!(driver.value().is_some(), built, "prefix {prefix}");
            let requested = policy.requests();
            let remaining = driver.remaining().unwrap();
            // Expire foreground authorization at every construction boundary.
            // Reclamation must remain authorized, including partial children
            // and completed children whose publication has not run.
            policy.expire_at_call(Some(0));
            let mut released = false;
            for _ in 0..remaining {
                if driver.reclaim_step(&mut policy).unwrap() == Reclaimed::Done {
                    released = true;
                    break;
                }
            }
            assert!(released, "cleanup count understated at prefix {prefix}");
            assert_eq!(driver.stage(), Stage::Released, "prefix {prefix}");
            assert!(driver.value().is_none(), "prefix {prefix}");
            assert_eq!(policy.live_bytes(), 0, "prefix {prefix}");
            assert_eq!(
                policy.requests(),
                requested,
                "cleanup allocated at {prefix}"
            );
            assert_eq!(driver.reclaim_step(&mut policy), Ok(Reclaimed::Done));
            assert!(driver.build_step(&mut policy).is_err());
            if built {
                reached_completion = true;
                break;
            }
        }
        assert!(
            reached_completion,
            "construction exceeded its declared bound"
        );
    }

    #[test]
    fn publication_refusal_retains_child_and_cancellation_reclaims_it() {
        for stop in [Phase::Ready, Phase::Published, Phase::Complete] {
            let mut parser = Limits::unlimited();
            let document = decode(&[0x81, 0x07], 2, &mut parser).unwrap();
            let mut a = Limits::unlimited();
            let mut value = MaybeUninit::<Option<Vec<u64>>>::uninit();
            let mut session = Session::new(<Option<Vec<u64>> as Reclaim<Limits>>::INITIAL);
            let mut pending = Pending::new(a.owner().unwrap());
            // SAFETY: this test exclusively owns destination and session.
            let mut slot =
                unsafe { Slot::new(Place::root(NonNull::from(&mut value)), &mut session) };
            crate::bounded::within_steps("complete child before publication", 64, || {
                let progress = build::<Option<Vec<u64>>, Limits>(
                    Context::root(&document, slot.reborrow(), &mut pending),
                    &mut a,
                )
                .unwrap();
                assert_eq!(progress, Built::Progress);
                if matches!(
                    slot.custody().observe().inner,
                    OptionalObservation::Held {
                        phase: Phase::Ready,
                        ..
                    }
                ) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
            assert!(
                slot.custody()
                    .inner
                    .child_place::<core::convert::Infallible>()
                    .unwrap()
                    .is_none(),
                "completed custody retained a construction projection"
            );
            let before = slot.custody().observe();
            let live = a.live_bytes();
            let requests = a.requests();
            a.refuse_next();
            assert!(
                build::<Option<Vec<u64>>, Limits>(
                    Context::root(&document, slot.reborrow(), &mut pending),
                    &mut a,
                )
                .is_err()
            );
            assert_eq!(slot.custody().observe(), before);
            assert_eq!(a.live_bytes(), live);
            assert_eq!(a.requests(), requests);
            a.clear_refusal();
            if stop != Phase::Ready {
                assert_eq!(
                    build::<Option<Vec<u64>>, Limits>(
                        Context::root(&document, slot.reborrow(), &mut pending),
                        &mut a,
                    )
                    .unwrap(),
                    Built::Progress
                );
                assert_eq!(a.requests(), requests, "publication acquired no storage");
                assert_eq!(
                    a.live_bytes(),
                    live,
                    "publication prematurely released storage"
                );
                if stop == Phase::Complete {
                    assert_eq!(
                        build::<Option<Vec<u64>>, Limits>(
                            Context::root(&document, slot.reborrow(), &mut pending),
                            &mut a,
                        )
                        .unwrap(),
                        Built::Done
                    );
                    assert_eq!(a.requests(), requests, "scratch release acquired storage");
                    assert!(
                        a.live_bytes() < live,
                        "scratch remains live after completion"
                    );
                }
            }
            pending.settle_all(a.performer());
            let count = remaining::<Option<Vec<u64>>, Limits>(slot.observe()).unwrap();
            crate::bounded::within_steps("publication cleanup", count, || {
                match reclaim::<Option<Vec<u64>>, Limits>(
                    slot.reborrow(),
                    &mut Cleanup::new(&mut a),
                )
                .unwrap()
                {
                    Reclaimed::Done => ControlFlow::Break(()),
                    _ => ControlFlow::Continue(()),
                }
            });
            assert_eq!(a.live_bytes(), 0);
        }
    }
}
