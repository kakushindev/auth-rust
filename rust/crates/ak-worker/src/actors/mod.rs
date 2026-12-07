//! The ported actors, by their fully qualified dramatiq names
//! (`FullyQualifiedActorName`: `<module>.<function>`).

use crate::{Decline, message::Message, task::Ctx};

pub mod events;
pub mod outposts;
pub mod sync;

/// Every actor this worker can run, in order of traffic.
pub const PORTED: &[&str] = &[
    events::DISPATCH,
    events::HANDLER,
    events::TRANSPORT,
    outposts::SESSION_END,
    sync::DIRECT_DISPATCH,
    sync::M2M_DISPATCH,
    sync::DELETE_DISPATCH,
    events::CLEANUP,
];

/// Run the actor of `message`.
pub(crate) async fn run(ctx: &mut Ctx<'_>, message: &Message) -> Result<(), Decline> {
    let args = &message.args;
    match message.actor_name.as_str() {
        events::DISPATCH => events::dispatch(ctx, args).await,
        events::HANDLER => events::handler(ctx, args).await,
        events::TRANSPORT => events::transport(ctx, args).await,
        events::CLEANUP => events::cleanup(ctx, args).await,
        outposts::SESSION_END => outposts::session_end(ctx, args).await,
        sync::DIRECT_DISPATCH => sync::direct_dispatch(ctx, args).await,
        sync::M2M_DISPATCH => sync::m2m_dispatch(ctx, args).await,
        sync::DELETE_DISPATCH => sync::delete_dispatch(ctx, args).await,
        _ => Err(Decline("actor not ported")),
    }
}
