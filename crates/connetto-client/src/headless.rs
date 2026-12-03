//! Per-task refusal of interactive keyring access.

tokio::task_local! {
    pub(crate) static ACTIVE: bool;
}

/// Run `future` with every connetto keyring call it makes refusing to prompt.
pub(crate) fn scope<F: core::future::Future>(
    future: F,
) -> impl core::future::Future<Output = F::Output> {
    ACTIVE.scope(true, future)
}

/// Whether the current task runs inside [`scope`].
#[cfg_attr(
    not(any(feature = "native-auth", test)),
    expect(
        dead_code,
        reason = "only native keyring callers inspect the prompt policy"
    )
)]
pub(crate) fn active() -> bool {
    ACTIVE.try_with(|active| *active).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    /// A sibling future keeps interactive access while the scoped future is pending.
    #[tokio::test]
    async fn headless_scope_does_not_change_other_futures() {
        let scoped = super::scope(async {
            tokio::task::yield_now().await;
            assert!(super::active());
        });
        let launch = async {
            tokio::task::yield_now().await;
            assert!(!super::active());
        };
        tokio::join!(scoped, launch);
        assert!(!super::active());
    }

    /// Dropping a pending scoped future leaves launch calls interactive.
    #[tokio::test]
    async fn headless_scope_drop_restores_caller_access() {
        let mut scoped = Box::pin(super::scope(async {
            assert!(super::active());
            core::future::pending::<()>().await;
        }));
        tokio::select! {
            biased;
            () = &mut scoped => panic!("the scoped future stays pending"),
            () = async {} => {}
        }
        drop(scoped);
        assert!(!super::active());
    }
}
