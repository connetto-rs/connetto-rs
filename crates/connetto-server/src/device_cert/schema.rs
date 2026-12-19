//! Device enrolments through core's service functions.

use std::time::SystemTime;

use connetto_core::SessionId;
use connetto_core::clock::DEVICE_SKEW;
use connetto_core::device_cert::{AttestationLevel, KeyId, Revoked};
use connetto_schema::authz_device_attestation::{
    DeviceAttestation, sql_types::DeviceAttestation as AttestationSql,
};
use connetto_schema::device_certificates_model::{
    DeviceCertificate, GetDeviceCertificateExpiresAt as _,
};
use connetto_schema::device_enrolment_scopes_model::{
    DeviceEnrolmentScope, GetDeviceEnrolmentScopeTableName as _, GetDeviceEnrolmentScopeVerb as _,
};
use connetto_schema::device_enrolments_model::{
    DeviceEnrolment, GetDeviceEnrolmentAttestation as _, GetDeviceEnrolmentEnrolledAt as _,
    GetDeviceEnrolmentLastSeen as _, GetDeviceEnrolmentPublicKey as _,
    GetDeviceEnrolmentRevokedAt as _, GetDeviceEnrolmentSessionId as _,
    GetDeviceEnrolmentUnrestricted as _, GetDeviceEnrolmentUserId as _,
};
use connetto_schema::revoked_device_certificates_model::{
    GetRevokedDeviceCertificateRevokedAt as _, GetRevokedDeviceCertificateSerial as _,
    RevokedDeviceCertificate,
};
use connetto_schema::{
    device_certificates, device_enrolment_scopes, device_enrolments, revoked_device_certificates,
};
use diesel::pg::{Pg, data_types::PgInterval};
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Binary, Bool, Interval, Nullable, Record, Text, Timestamptz};
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl};
use futures_util::TryStreamExt as _;
use rosetta_uuid::sql_types::Uuid as IdentifierSql;

use super::enrolment::{Device, Enrolment, EnrolmentError, KeyRecord, Recorded, Revocation};
use crate::capability::{ServiceRole, act_as, reset_role};

// PostgreSQL returns each service row as one composite value.
type EnrolmentRow = <DeviceEnrolment as Queryable<device_enrolments::SqlType, Pg>>::Row;
type CertificateRow = <DeviceCertificate as Queryable<device_certificates::SqlType, Pg>>::Row;
type ScopeRow = <DeviceEnrolmentScope as Queryable<device_enrolment_scopes::SqlType, Pg>>::Row;
type RevokedRow =
    <RevokedDeviceCertificate as Queryable<revoked_device_certificates::SqlType, Pg>>::Row;

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    /// Enrol a public key through a live session.
    #[sql_name = "authz.enrol_device"]
    fn enrol_device(
        target_user: IdentifierSql,
        target_session: IdentifierSql,
        key_bytes: Binary,
        level: AttestationSql,
        device_scope: Text,
    ) -> Bool;
    /// Renew the device's session and scope.
    #[sql_name = "authz.renew_device"]
    fn renew_device(
        target_key: Binary,
        target_user: IdentifierSql,
        target_session: IdentifierSql,
        device_scope: Text,
    );
    /// Record an issued certificate.
    #[sql_name = "authz.issue_device_certificate"]
    fn issue_device_certificate(
        certificate_serial: Binary,
        target_key: Binary,
        certificate_issuer: Binary,
        expires: Timestamptz,
    );
    /// Revoke the device and its enrolling session.
    #[sql_name = "authz.revoke_device"]
    fn revoke_device(target_key: Binary) -> Record<(Bool, Nullable<IdentifierSql>)>;
    /// Allocate an issuer's list number.
    #[sql_name = "authz.next_device_certificate_number"]
    fn next_device_certificate_number(target_issuer: Binary) -> BigInt;
    /// Read retained certificate revocations.
    #[sql_name = "authz.revoked_device_certificates"]
    fn retained_revocations(
        target_issuer: Binary,
        acceptance_skew: Interval,
    ) -> Record<revoked_device_certificates::SqlType>;
    /// Read an account's devices.
    #[sql_name = "authz.devices_for_user"]
    fn devices_for_user(target_user: IdentifierSql) -> Record<device_enrolments::SqlType>;
    /// Read a device enrolment.
    #[sql_name = "authz.device_enrolment"]
    fn device_enrolment(target_key: Binary) -> Record<device_enrolments::SqlType>;
    /// Read a device's certificates.
    #[sql_name = "authz.device_certificates_for_key"]
    fn device_certificates_for_key(target_key: Binary) -> Record<device_certificates::SqlType>;
    /// Read a restricted device's permissions.
    #[sql_name = "authz.device_enrolment_scopes"]
    fn device_scopes(target_key: Binary) -> Record<device_enrolment_scopes::SqlType>;
    /// Read the transaction's database time.
    #[sql_name = "now"]
    fn database_now() -> Timestamptz;
}

/// Decode a service function's composite row with its generated model.
fn model<Sql, Model: Queryable<Sql, Pg>>(row: Model::Row) -> QueryResult<Model> {
    Model::build(row).map_err(diesel::result::Error::DeserializationError)
}

/// Read one enrolment through the service function.
async fn enrolment_row(
    connection: &mut AsyncPgConnection,
    key: KeyId,
) -> QueryResult<Option<DeviceEnrolment>> {
    diesel::select(device_enrolment(key.as_bytes().as_slice()))
        .get_result::<EnrolmentRow>(connection)
        .await
        .optional()?
        .map(model::<device_enrolments::SqlType, DeviceEnrolment>)
        .transpose()
}

/// Convert a generated timestamp to the public clock type.
fn instant(value: rosetta_utc::TimestampUTC) -> QueryResult<SystemTime> {
    SystemTime::try_from(*value.as_ref())
        .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))
}

/// Convert the core session identity to its wire type.
fn session_id(value: &rosetta_uuid::Uuid) -> SessionId {
    SessionId::from_uuid(uuid::Uuid::from_bytes(*value.as_bytes()))
}

/// The core device enrolment service.
#[derive(Debug, Default)]
pub struct EnrolmentStore;

impl EnrolmentStore {
    /// Record a certificate for a new or renewed device.
    ///
    /// # Errors
    ///
    /// Returns an error when the service refuses a statement.
    pub async fn record(
        &self,
        connection: &mut AsyncPgConnection,
        enrolment: Enrolment,
    ) -> Result<Recorded, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let existing = enrolment_row(connection, enrolment.key).await?;
                let refusal = existing.as_ref().and_then(|row| {
                    if row.revoked_at().is_some() {
                        Some(Recorded::Revoked)
                    } else if row.user_id() != &enrolment.user {
                        Some(Recorded::HeldElsewhere)
                    } else {
                        None
                    }
                });
                if let Some(refusal) = refusal {
                    reset_role(connection).await?;
                    return Ok(refusal);
                }
                let session = rosetta_uuid::Uuid::from(*enrolment.session.as_uuid());
                let attestation = match enrolment.attestation {
                    AttestationLevel::ChipProven => DeviceAttestation::ChipProven,
                    AttestationLevel::AppAttested => DeviceAttestation::AppAttested,
                    AttestationLevel::Unproven => DeviceAttestation::Unproven,
                };
                let first = diesel::select(enrol_device(
                    enrolment.user,
                    session,
                    &enrolment.public_key,
                    attestation,
                    &enrolment.bot_list,
                ))
                .get_result::<bool>(connection)
                .await?;
                if !first {
                    diesel::select(renew_device(
                        enrolment.key.as_bytes().as_slice(),
                        enrolment.user,
                        session,
                        &enrolment.bot_list,
                    ))
                    .execute(connection)
                    .await?;
                }
                diesel::select(issue_device_certificate(
                    enrolment.serial.as_slice(),
                    enrolment.key.as_bytes().as_slice(),
                    enrolment.issuer.as_bytes().as_slice(),
                    crate::authn::schema::Instant::from(enrolment.expires_at),
                ))
                .execute(connection)
                .await?;
                reset_role(connection).await?;
                Ok(Recorded::Granted { first })
            })
            .await
            .map_err(EnrolmentError::Query)
    }

    /// List an account's devices, including revoked devices.
    ///
    /// # Errors
    ///
    /// Returns an error when a service read or row decoding fails.
    pub async fn devices(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Vec<Device>, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let rows = diesel::select(devices_for_user(*user))
                    .load::<EnrolmentRow>(connection)
                    .await?;
                let devices = rows
                    .into_iter()
                    .map(|row| {
                        let row = model::<device_enrolments::SqlType, DeviceEnrolment>(row)?;
                        Ok(Device {
                            key: key_id(row.id())?,
                            enrolled_at: instant(*row.enrolled_at())?,
                            last_seen: instant(*row.last_seen())?,
                            revoked_at: row.revoked_at().map(instant).transpose()?,
                            session: session_id(row.session_id()),
                        })
                    })
                    .collect::<QueryResult<Vec<_>>>()?;
                reset_role(connection).await?;
                Ok(devices)
            })
            .await
            .map_err(EnrolmentError::Query)
    }

    /// Revoke a device belonging to the named account, if any.
    ///
    /// # Errors
    ///
    /// Returns an error when a service statement fails.
    pub async fn revoke(
        &self,
        connection: &mut AsyncPgConnection,
        user: Option<&rosetta_uuid::Uuid>,
        key: KeyId,
    ) -> Result<Revocation, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let result = match enrolment_row(connection, key).await? {
                    Some(row) if user.is_none_or(|user| user == row.user_id()) => {
                        let (changed, ended_session) =
                            diesel::select(revoke_device(key.as_bytes().as_slice()))
                                .get_result::<(bool, Option<rosetta_uuid::Uuid>)>(connection)
                                .await?;
                        // Recheck ownership under the lock acquired by `revoke_device`.
                        let row = enrolment_row(connection, key)
                            .await?
                            .filter(|row| user.is_none_or(|user| user == row.user_id()))
                            .ok_or(diesel::result::Error::RollbackTransaction)?;
                        let session = session_id(row.session_id());
                        if changed {
                            Revocation::Revoked {
                                user: *row.user_id(),
                                enrolment_session: session,
                                session: ended_session.as_ref().map(session_id),
                            }
                        } else {
                            Revocation::AlreadyRevoked { session }
                        }
                    }
                    _ => Revocation::NotFound,
                };
                reset_role(connection).await?;
                Ok(result)
            })
            .await
            .or_else(|error| match error {
                diesel::result::Error::RollbackTransaction => Ok(Revocation::NotFound),
                error => Err(EnrolmentError::Query(error)),
            })
    }

    /// Read retained certificate revocations within the peer acceptance window.
    ///
    /// # Errors
    ///
    /// Returns an error when a service read or row decoding fails.
    pub async fn revoked_serials(
        &self,
        connection: &mut AsyncPgConnection,
        issuer: KeyId,
    ) -> Result<Vec<Revoked>, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let skew =
                    PgInterval::from_microseconds(i64::try_from(DEVICE_SKEW.as_micros()).map_err(
                        |error| diesel::result::Error::SerializationError(Box::new(error)),
                    )?);
                let rows = diesel::select(retained_revocations(issuer.as_bytes().as_slice(), skew))
                    .load::<RevokedRow>(connection)
                    .await?;
                let revoked = rows
                    .into_iter()
                    .map(|row| {
                        let row = model::<
                            revoked_device_certificates::SqlType,
                            RevokedDeviceCertificate,
                        >(row)?;
                        Ok(Revoked {
                            serial: row.serial().clone(),
                            at: instant(*row.revoked_at())?,
                        })
                    })
                    .collect::<QueryResult<Vec<_>>>()?;
                reset_role(connection).await?;
                Ok(revoked)
            })
            .await
            .map_err(EnrolmentError::Query)
    }

    /// Allocate the issuer's next revocation-list number.
    ///
    /// # Errors
    ///
    /// Returns an error when the service fails or the number is out of range.
    pub async fn next_list_number(
        &self,
        connection: &mut AsyncPgConnection,
        issuer: KeyId,
    ) -> Result<u64, EnrolmentError> {
        let number = connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let number =
                    diesel::select(next_device_certificate_number(issuer.as_bytes().as_slice()))
                        .get_result::<i64>(connection)
                        .await?;
                reset_role(connection).await?;
                Ok(number)
            })
            .await
            .map_err(EnrolmentError::Query)?;
        u64::try_from(number).map_err(EnrolmentError::ListNumber)
    }

    /// Read the attestation retained from the device's first enrolment.
    ///
    /// # Errors
    ///
    /// Returns an error when the service read fails.
    pub async fn stored_attestation(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
        key: KeyId,
    ) -> Result<Option<AttestationLevel>, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let level = enrolment_row(connection, key)
                    .await?
                    .filter(|row| row.user_id() == user)
                    .map(|row| match row.attestation() {
                        DeviceAttestation::ChipProven => AttestationLevel::ChipProven,
                        DeviceAttestation::AppAttested => AttestationLevel::AppAttested,
                        DeviceAttestation::Unproven => AttestationLevel::Unproven,
                    });
                reset_role(connection).await?;
                Ok(level)
            })
            .await
            .map_err(EnrolmentError::Query)
    }

    /// Read the device identity and certificate lifetime used by writer decisions.
    ///
    /// # Errors
    ///
    /// Returns an error when a service read or row decoding fails.
    pub async fn key_record(
        &self,
        connection: &mut AsyncPgConnection,
        user: Option<&rosetta_uuid::Uuid>,
        key: KeyId,
    ) -> Result<Option<KeyRecord>, EnrolmentError> {
        connection
            .transaction::<_, diesel::result::Error, _>(async move |connection| {
                act_as(connection, ServiceRole::Enrolment).await?;
                let Some(row) = enrolment_row(connection, key)
                    .await?
                    .filter(|row| user.is_none_or(|user| row.user_id() == user))
                else {
                    reset_role(connection).await?;
                    return Ok(None);
                };
                let expiry = diesel::select(device_certificates_for_key(key.as_bytes().as_slice()))
                    .load_stream::<CertificateRow>(connection)
                    .await?
                    .try_fold(None, async |latest, certificate| {
                        let certificate =
                            model::<device_certificates::SqlType, DeviceCertificate>(certificate)?;
                        Ok::<_, diesel::result::Error>(
                            latest.max(Some(instant(*certificate.expires_at())?)),
                        )
                    })
                    .await?;
                let now = SystemTime::from(
                    diesel::select(database_now())
                        .get_result::<crate::authn::schema::Instant>(connection)
                        .await?,
                );
                let bot_list = if *row.unrestricted() {
                    "*".to_owned()
                } else {
                    let scopes = diesel::select(device_scopes(key.as_bytes().as_slice()))
                        .load::<ScopeRow>(connection)
                        .await?;
                    let mut entries = scopes
                        .into_iter()
                        .map(|scope| {
                            let scope = model::<
                                device_enrolment_scopes::SqlType,
                                DeviceEnrolmentScope,
                            >(scope)?;
                            let verb = match scope.verb() {
                                connetto_schema::authz_list_verb::ListVerb::Read => "read",
                                connetto_schema::authz_list_verb::ListVerb::Insert => "insert",
                                connetto_schema::authz_list_verb::ListVerb::Update => "update",
                                connetto_schema::authz_list_verb::ListVerb::Delete => "delete",
                                connetto_schema::authz_list_verb::ListVerb::Propose => "propose",
                            };
                            Ok(format!("{}:{verb}", scope.table_name()))
                        })
                        .collect::<QueryResult<Vec<_>>>()?;
                    entries.sort_unstable();
                    entries.join(",")
                };
                let record = KeyRecord {
                    user: *row.user_id(),
                    revoked: row.revoked_at().is_some(),
                    certificate_live: expiry.is_some_and(|expiry| expiry > now),
                    certificate_live_past_skew: expiry
                        .is_some_and(|expiry| expiry + DEVICE_SKEW > now),
                    certificate_expiry: expiry,
                    public_key: row.public_key().clone(),
                    bot_list: Some(bot_list),
                };
                reset_role(connection).await?;
                Ok(Some(record))
            })
            .await
            .map_err(EnrolmentError::Query)
    }
}

/// Decode a device key stored as `BYTEA`.
///
/// # Errors
///
/// Returns an error when the key is not 32 bytes.
fn key_id(bytes: &[u8]) -> QueryResult<KeyId> {
    <[u8; 32]>::try_from(bytes)
        .map(KeyId::from_bytes)
        .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))
}
