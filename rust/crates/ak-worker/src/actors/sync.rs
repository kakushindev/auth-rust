//! The SCIM provider's outgoing-sync dispatchers.
//!
//! `authentik.lib.sync.outgoing.tasks.SyncTasks.sync_signal_*_dispatch`
//! bound to `SCIMProvider`: one task per provider for every changed user,
//! group or membership, and per mapping for a deletion. The per-provider
//! tasks themselves (HTTP to the SCIM server, property mappings) stay on
//! the Python worker. The Enterprise providers' dispatchers are not ported.

use ak_events::task::{RelObj, enqueue_with};
use ak_pickle::write::Obj;

use crate::{
    Decline, db,
    message::{Arg, boolean, int, pk_str, text, to_obj},
    task::Ctx,
};

pub const DIRECT_DISPATCH: &str = "authentik.providers.scim.tasks.scim_sync_direct_dispatch";
pub const DELETE_DISPATCH: &str = "authentik.providers.scim.tasks.scim_sync_delete_dispatch";
pub const M2M_DISPATCH: &str = "authentik.providers.scim.tasks.scim_sync_m2m_dispatch";
const DIRECT: &str = "authentik.providers.scim.tasks.scim_sync_direct";
const DELETE: &str = "authentik.providers.scim.tasks.scim_sync_delete";
const M2M: &str = "authentik.providers.scim.tasks.scim_sync_m2m";

/// `SCIMProvider.objects.filter(Q(backchannel_application__isnull=False) |
/// Q(application__isnull=False))`.
const ASSIGNED: &str = "SELECT p.id, p.name FROM authentik_providers_scim_scimprovider s INNER \
                        JOIN authentik_core_provider p ON s.provider_ptr_id = p.id LEFT OUTER \
                        JOIN authentik_core_application a ON p.id = a.provider_id WHERE \
                        (p.backchannel_application_id IS NOT NULL OR \
                        a.policybindingmodel_ptr_id IS NOT NULL)";

/// `path_to_class(model)._meta.model_name` for the synced models.
fn model_name(path: &str) -> Result<&'static str, Decline> {
    match path {
        "authentik.core.models.User" => Ok("user"),
        "authentik.core.models.Group" => Ok("group"),
        _ => Err(Decline("sync model")),
    }
}

fn rel(provider: i32) -> RelObj<'static> {
    RelObj {
        app_label: "authentik_providers_scim",
        model: "scimprovider",
        id: provider.to_string(),
    }
}

async fn send(
    ctx: &mut Ctx<'_>,
    actor: &str,
    args: Vec<Obj>,
    provider: i32,
    uid: &str,
) -> Result<(), Decline> {
    enqueue_with(
        ctx.conn,
        ctx.tenant(),
        actor,
        args,
        Some(rel(provider)),
        Some(uid),
        chrono::Utc::now(),
    )
    .await
    .map_err(|err| match err {
        ak_events::Error::Database(_) => Decline("database error"),
        ak_events::Error::Unsupported(what) => Decline(what),
    })
    .map(|_| ())
}

async fn assigned(ctx: &mut Ctx<'_>) -> Result<Vec<(i32, String)>, Decline> {
    sqlx::query_as(ASSIGNED)
        .fetch_all(&mut *ctx.conn)
        .await
        .map_err(db)
}

/// `sync_signal_direct_dispatch(model, pk)`.
pub async fn direct_dispatch(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    let [model, pk] = args else {
        return Err(Decline("argument count"));
    };
    let path = text(model).ok_or(Decline("model argument"))?;
    let name = model_name(path)?;
    let pk_obj = to_obj(pk).ok_or(Decline("pk argument"))?;
    let pk_text = pk_str(pk).ok_or(Decline("pk argument"))?;
    for (provider, provider_name) in assigned(ctx).await? {
        send(
            ctx,
            DIRECT,
            vec![
                Obj::str(path),
                pk_obj.clone(),
                Obj::Int(i128::from(provider)),
            ],
            provider,
            &format!("{provider_name}:{name}:{pk_text}:direct"),
        )
        .await?;
    }
    Ok(())
}

/// `sync_signal_delete_dispatch(model, mappings)`.
pub async fn delete_dispatch(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    let [model, mappings] = args else {
        return Err(Decline("argument count"));
    };
    let path = text(model).ok_or(Decline("model argument"))?;
    let name = model_name(path)?;
    let mappings = mappings.items().ok_or(Decline("mappings argument"))?;
    for mapping in mappings {
        let [provider_pk, identifier] = mapping.items().ok_or(Decline("mapping"))? else {
            return Err(Decline("mapping length"));
        };
        let provider_id = int(provider_pk)
            .or_else(|| text(provider_pk)?.parse().ok())
            .and_then(|id| i32::try_from(id).ok())
            .ok_or(Decline("mapping provider pk"))?;
        let provider_name: Option<String> = sqlx::query_scalar(
            "SELECT p.name FROM authentik_providers_scim_scimprovider s INNER JOIN \
             authentik_core_provider p ON s.provider_ptr_id = p.id WHERE s.provider_ptr_id = $1",
        )
        .bind(provider_id)
        .fetch_optional(&mut *ctx.conn)
        .await
        .map_err(db)?;
        let Some(provider_name) = provider_name else {
            continue;
        };
        let identifier_text = pk_str(identifier).ok_or(Decline("mapping identifier"))?;
        send(
            ctx,
            DELETE,
            vec![
                Obj::str(path),
                to_obj(identifier).ok_or(Decline("mapping identifier"))?,
                to_obj(provider_pk).ok_or(Decline("mapping provider pk"))?,
            ],
            provider_id,
            &format!("{provider_name}:{name}:{identifier_text}:delete"),
        )
        .await?;
    }
    Ok(())
}

/// `sync_signal_m2m_dispatch(instance_pk, action, pk_set, reverse)`.
pub async fn m2m_dispatch(ctx: &mut Ctx<'_>, args: &[Arg]) -> Result<(), Decline> {
    let [instance_pk, action, pk_set, reverse] = args else {
        return Err(Decline("argument count"));
    };
    let action = to_obj(action).ok_or(Decline("action argument"))?;
    let reverse = boolean(reverse).ok_or(Decline("reverse argument"))?;
    let pks = pk_set.items().ok_or(Decline("pk set argument"))?;
    let instance = to_obj(instance_pk).ok_or(Decline("instance pk argument"))?;
    let instance_text = pk_str(instance_pk).ok_or(Decline("instance pk argument"))?;
    let pk_objs: Vec<Obj> = pks
        .iter()
        .map(to_obj)
        .collect::<Option<_>>()
        .ok_or(Decline("pk set argument"))?;
    let pk_texts: Vec<String> = pks
        .iter()
        .map(pk_str)
        .collect::<Option<_>>()
        .ok_or(Decline("pk set argument"))?;
    for (provider, provider_name) in assigned(ctx).await? {
        let provider_obj = Obj::Int(i128::from(provider));
        if reverse {
            send(
                ctx,
                M2M,
                vec![
                    instance.clone(),
                    provider_obj,
                    action.clone(),
                    Obj::List(pk_objs.clone()),
                ],
                provider,
                &format!("{provider_name}:group:{instance_text}:m2m"),
            )
            .await?;
        } else {
            for (pk, pk_text) in pk_objs.iter().zip(&pk_texts) {
                send(
                    ctx,
                    M2M,
                    vec![
                        pk.clone(),
                        provider_obj.clone(),
                        action.clone(),
                        Obj::List(vec![instance.clone()]),
                    ],
                    provider,
                    &format!("{provider_name}:group:{pk_text}:m2m"),
                )
                .await?;
            }
        }
    }
    Ok(())
}
