use super::*;

#[test]
fn cancelling_the_middle_waiter_preserves_the_active_turn() {
    const LIMIT: Duration = Duration::from_secs(5);
    enum Event {
        Waiting,
        Finished(Result<UploadTurn, CallError>),
    }

    let queue = Arc::new(UploadQueue::default());
    let a = queue.enter("A", None, &|| false).unwrap();
    let enqueue = |id: &'static str| {
        let queue = Arc::clone(&queue);
        let (reply, abort) = mpsc::channel();
        let (report, events) = mpsc::channel();
        thread::spawn(move || {
            // enter checks cancellation after enqueueing, outside the queue lock.
            let result = queue.enter(id, None, &|| {
                report.send(Event::Waiting).is_err() || abort.recv_timeout(LIMIT).unwrap()
            });
            let _ = report.send(Event::Finished(result));
        });
        let next = move || events.recv_timeout(LIMIT).expect("queue stalled");
        assert!(matches!(next(), Event::Waiting));
        (reply, next)
    };

    let (cancel, b) = enqueue("B");
    let second = Arc::clone(&queue.turns.try_lock().unwrap()[1]);
    let (resume, c) = enqueue("C");
    assert!(Arc::ptr_eq(&second, &queue.turns.try_lock().unwrap()[1]));
    cancel.send(true).unwrap();
    assert!(matches!(b(), Event::Finished(Err(e)) if e.is_transient()));

    // C must check the head and wait again while A still owns its turn.
    resume.send(false).unwrap();
    assert!(matches!(c(), Event::Waiting));
    drop(a);
    resume.send(false).unwrap();
    assert!(matches!(c(), Event::Finished(Ok(_))));
    assert!(queue.turns.lock().unwrap().is_empty());
}
