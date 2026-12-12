//! The gRPC service. The client's handles are owned by one task, which
//! runs the operations the RPCs send it one at a time, in the order they
//! arrive; no lock guards them. The runner calls one RPC at a time anyway.

use tokio::sync::{mpsc, oneshot};
use tonic::{Request, Response, Status};

use crate::handles::{Failure, Handles};
use crate::pb::{self, mls_client_server::MlsClient};

/// The name the client reports.
const NAME: &str = "emls";

/// An operation on the handles, which sends its own result back.
type Job = Box<dyn FnOnce(&mut Handles) + Send>;

/// The MLSClient service: a sender of jobs to the task owning the handles.
pub struct Service {
    /// Where to send jobs.
    jobs: mpsc::UnboundedSender<Job>,
}

impl Service {
    /// Spawns the task owning the handles on the current Tokio runtime and
    /// returns the service feeding it.
    pub fn start() -> Self {
        let (jobs, mut queue) = mpsc::unbounded_channel::<Job>();
        tokio::spawn(async move {
            let mut handles = Handles::default();
            while let Some(job) = queue.recv().await {
                job(&mut handles);
            }
        });
        Self { jobs }
    }

    /// Runs `operation` on the handles and returns its result as a gRPC
    /// response.
    ///
    /// # Errors
    ///
    /// Returns the operation's failure as a status, INTERNAL if the
    /// operation panicked, and UNAVAILABLE once the task owning the handles
    /// has stopped after such a panic.
    async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Handles) -> Result<T, Failure> + Send + 'static,
    ) -> Result<Response<T>, Status> {
        let (reply, result) = oneshot::channel();
        self.jobs
            .send(Box::new(move |handles| {
                let _ = reply.send(operation(handles));
            }))
            .map_err(|_| Status::unavailable("the client's state was lost to an earlier panic"))?;
        result
            .await
            .map_err(|_| Status::internal("the operation panicked"))?
            .map(Response::new)
            .map_err(status)
    }
}

/// Maps a failure to a gRPC status: UNIMPLEMENTED for what emls does not
/// offer, NOT_FOUND for an unknown handle, INVALID_ARGUMENT for a
/// malformed request, INTERNAL for changes that do not rebuild the group,
/// and ABORTED for an operation emls refused.
fn status(failure: Failure) -> Status {
    let message = failure.to_string();
    match failure {
        Failure::Unsupported(_) => Status::unimplemented(message),
        Failure::UnknownHandle { .. } => Status::not_found(message),
        Failure::InvalidRequest(_) | Failure::Decode { .. } => Status::invalid_argument(message),
        Failure::PartsMismatch(_) => Status::internal(message),
        Failure::Emls(_)
        | Failure::Encode(_)
        | Failure::Crypto(_)
        | Failure::UnexpectedMessage { .. } => Status::aborted(message),
    }
}

#[tonic::async_trait]
impl MlsClient for Service {
    async fn name(
        &self,
        _: Request<pb::NameRequest>,
    ) -> Result<Response<pb::NameResponse>, Status> {
        Ok(Response::new(pb::NameResponse {
            name: NAME.to_owned(),
        }))
    }

    async fn supported_ciphersuites(
        &self,
        _: Request<pb::SupportedCiphersuitesRequest>,
    ) -> Result<Response<pb::SupportedCiphersuitesResponse>, Status> {
        Ok(Response::new(pb::SupportedCiphersuitesResponse {
            ciphersuites: Handles::supported_suites(),
        }))
    }

    async fn create_group(
        &self,
        request: Request<pb::CreateGroupRequest>,
    ) -> Result<Response<pb::CreateGroupResponse>, Status> {
        self.run(move |h| h.create_group(request.into_inner()))
            .await
    }

    async fn create_key_package(
        &self,
        request: Request<pb::CreateKeyPackageRequest>,
    ) -> Result<Response<pb::CreateKeyPackageResponse>, Status> {
        self.run(move |h| h.create_key_package(request.into_inner()))
            .await
    }

    async fn join_group(
        &self,
        request: Request<pb::JoinGroupRequest>,
    ) -> Result<Response<pb::JoinGroupResponse>, Status> {
        self.run(move |h| h.join_group(request.into_inner())).await
    }

    async fn external_join(
        &self,
        request: Request<pb::ExternalJoinRequest>,
    ) -> Result<Response<pb::ExternalJoinResponse>, Status> {
        self.run(move |h| h.external_join(request.into_inner()))
            .await
    }

    async fn group_info(
        &self,
        request: Request<pb::GroupInfoRequest>,
    ) -> Result<Response<pb::GroupInfoResponse>, Status> {
        self.run(move |h| h.group_info(request.into_inner())).await
    }

    async fn state_auth(
        &self,
        request: Request<pb::StateAuthRequest>,
    ) -> Result<Response<pb::StateAuthResponse>, Status> {
        self.run(move |h| h.state_auth(request.into_inner())).await
    }

    async fn export(
        &self,
        request: Request<pb::ExportRequest>,
    ) -> Result<Response<pb::ExportResponse>, Status> {
        self.run(move |h| h.export(request.into_inner())).await
    }

    async fn protect(
        &self,
        request: Request<pb::ProtectRequest>,
    ) -> Result<Response<pb::ProtectResponse>, Status> {
        self.run(move |h| h.protect(request.into_inner())).await
    }

    async fn unprotect(
        &self,
        request: Request<pb::UnprotectRequest>,
    ) -> Result<Response<pb::UnprotectResponse>, Status> {
        self.run(move |h| h.unprotect(request.into_inner())).await
    }

    async fn store_psk(
        &self,
        request: Request<pb::StorePskRequest>,
    ) -> Result<Response<pb::StorePskResponse>, Status> {
        self.run(move |h| h.store_psk(request.into_inner())).await
    }

    async fn add_proposal(
        &self,
        request: Request<pb::AddProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.add_proposal(request.into_inner()))
            .await
    }

    async fn update_proposal(
        &self,
        request: Request<pb::UpdateProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.update_proposal(request.into_inner()))
            .await
    }

    async fn remove_proposal(
        &self,
        request: Request<pb::RemoveProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.remove_proposal(request.into_inner()))
            .await
    }

    async fn external_psk_proposal(
        &self,
        request: Request<pb::ExternalPskProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.external_psk_proposal(request.into_inner()))
            .await
    }

    async fn resumption_psk_proposal(
        &self,
        request: Request<pb::ResumptionPskProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.resumption_psk_proposal(request.into_inner()))
            .await
    }

    async fn group_context_extensions_proposal(
        &self,
        request: Request<pb::GroupContextExtensionsProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.group_context_extensions_proposal(request.into_inner()))
            .await
    }

    async fn commit(
        &self,
        request: Request<pb::CommitRequest>,
    ) -> Result<Response<pb::CommitResponse>, Status> {
        self.run(move |h| h.commit(request.into_inner())).await
    }

    async fn handle_commit(
        &self,
        request: Request<pb::HandleCommitRequest>,
    ) -> Result<Response<pb::HandleCommitResponse>, Status> {
        self.run(move |h| h.handle_commit(request.into_inner()))
            .await
    }

    async fn handle_pending_commit(
        &self,
        request: Request<pb::HandlePendingCommitRequest>,
    ) -> Result<Response<pb::HandleCommitResponse>, Status> {
        self.run(move |h| h.handle_pending_commit(request.into_inner()))
            .await
    }

    async fn re_init_proposal(
        &self,
        request: Request<pb::ReInitProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.reinit_proposal(request.into_inner()))
            .await
    }

    async fn re_init_commit(
        &self,
        request: Request<pb::CommitRequest>,
    ) -> Result<Response<pb::CommitResponse>, Status> {
        self.run(move |h| h.commit(request.into_inner())).await
    }

    async fn handle_pending_re_init_commit(
        &self,
        request: Request<pb::HandlePendingCommitRequest>,
    ) -> Result<Response<pb::HandleReInitCommitResponse>, Status> {
        self.run(move |h| h.handle_pending_reinit_commit(request.into_inner()))
            .await
    }

    async fn handle_re_init_commit(
        &self,
        request: Request<pb::HandleCommitRequest>,
    ) -> Result<Response<pb::HandleReInitCommitResponse>, Status> {
        self.run(move |h| h.handle_reinit_commit(request.into_inner()))
            .await
    }

    async fn re_init_welcome(
        &self,
        request: Request<pb::ReInitWelcomeRequest>,
    ) -> Result<Response<pb::CreateSubgroupResponse>, Status> {
        self.run(move |h| h.reinit_welcome(request.into_inner()))
            .await
    }

    async fn handle_re_init_welcome(
        &self,
        request: Request<pb::HandleReInitWelcomeRequest>,
    ) -> Result<Response<pb::JoinGroupResponse>, Status> {
        self.run(move |h| h.handle_reinit_welcome(request.into_inner()))
            .await
    }

    async fn create_branch(
        &self,
        request: Request<pb::CreateBranchRequest>,
    ) -> Result<Response<pb::CreateSubgroupResponse>, Status> {
        self.run(move |h| h.create_branch(request.into_inner()))
            .await
    }

    async fn handle_branch(
        &self,
        request: Request<pb::HandleBranchRequest>,
    ) -> Result<Response<pb::HandleBranchResponse>, Status> {
        self.run(move |h| h.handle_branch(request.into_inner()))
            .await
    }

    async fn new_member_add_proposal(
        &self,
        request: Request<pb::NewMemberAddProposalRequest>,
    ) -> Result<Response<pb::NewMemberAddProposalResponse>, Status> {
        self.run(move |h| h.new_member_add_proposal(request.into_inner()))
            .await
    }

    async fn create_external_signer(
        &self,
        request: Request<pb::CreateExternalSignerRequest>,
    ) -> Result<Response<pb::CreateExternalSignerResponse>, Status> {
        self.run(move |h| h.create_external_signer(request.into_inner()))
            .await
    }

    async fn add_external_signer(
        &self,
        request: Request<pb::AddExternalSignerRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.add_external_signer(request.into_inner()))
            .await
    }

    async fn external_signer_proposal(
        &self,
        request: Request<pb::ExternalSignerProposalRequest>,
    ) -> Result<Response<pb::ProposalResponse>, Status> {
        self.run(move |h| h.external_signer_proposal(request.into_inner()))
            .await
    }

    async fn free(
        &self,
        request: Request<pb::FreeRequest>,
    ) -> Result<Response<pb::FreeResponse>, Status> {
        self.run(move |h| Ok(h.free(request.into_inner()))).await
    }
}
