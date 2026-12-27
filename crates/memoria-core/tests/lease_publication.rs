use memoria_core::{
    decapod_state::{DecapodStateMachine, TodoAddInput, TodoUpdateInput},
    storage_backend::{
        AtomicCommitRequest, AtomicCommitResponse, InMemoryBackend, MemoriaBackendKind,
        MemoriaStorageBackend, ReadLookupRequest, ReadLookupResponse,
    },
};
use std::sync::Arc;

struct Interleaved {
    shared: Arc<InMemoryBackend>,
}

impl MemoriaStorageBackend for Interleaved {
    fn backend_kind(&self) -> MemoriaBackendKind {
        self.shared.backend_kind()
    }
    fn read_batch(&self, req: &ReadLookupRequest) -> Result<ReadLookupResponse, String> {
        self.shared.read_batch(req)
    }
    fn commit_atomic(&self, req: &AtomicCommitRequest) -> Result<AtomicCommitResponse, String> {
        DecapodStateMachine::new(self.shared.clone(), "b")
            .lease_claim("task", "b", 60, 61)
            .unwrap();
        self.shared.commit_atomic(req)
    }
}

fn start() -> Arc<InMemoryBackend> {
    let backend = Arc::new(InMemoryBackend::new());
    DecapodStateMachine::new(backend.clone(), "a")
        .todo_add(TodoAddInput {
            id: "task".into(),
            title: "current".into(),
            description: String::new(),
            priority: 1,
            depends_on: vec![],
            tags: vec![],
            owner: None,
            now_unix: 0,
        })
        .unwrap();
    backend
}

fn update(at: u64) -> TodoUpdateInput {
    TodoUpdateInput {
        title: Some("stale".into()),
        now_unix: at,
        ..Default::default()
    }
}

#[test]
fn fence_first_claim_and_takeover_at_publication() {
    for claimed in [true, false] {
        let shared = start();
        let initial = DecapodStateMachine::new(shared.clone(), "a");
        let expected = if claimed {
            let lease = initial.lease_claim("task", "a", 60, 1).unwrap();
            Some(("a", lease.lease_generation))
        } else {
            None
        };
        let old = DecapodStateMachine::new(
            Interleaved {
                shared: shared.clone(),
            },
            "a",
        );
        let result = old.todo_update("task", update(59), expected);
        assert_eq!(initial.lease_get("task").unwrap().unwrap().holder, "b");
        assert!(
            result.is_err(),
            "outdated update committed with claimed={claimed}"
        );
        assert_eq!(initial.todo_get("task").unwrap().unwrap().title, "current");
    }
}

#[test]
fn expiry_is_exclusive_for_update_and_renewal() {
    let shared = start();
    let state = DecapodStateMachine::new(shared, "a");
    let lease = state.lease_claim("task", "a", 60, 1).unwrap();
    assert!(state
        .todo_update("task", update(61), Some(("a", lease.lease_generation)))
        .is_err());
    assert!(state
        .lease_renew("task", "a", lease.lease_generation, 60, 61)
        .is_err());
    assert!(state.lease_claim("task", "b", 60, 61).is_ok());
}
