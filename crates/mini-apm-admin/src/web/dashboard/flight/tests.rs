use super::*;
use std::future::pending;
use std::task::Poll;

#[tokio::test]
async fn overlap_shares_a_result_by_key_but_later_loads_are_fresh() {
    let flights = Flights::new();
    let (send, receive) = oneshot::channel();
    let mut first = std::pin::pin!(flights.load(1, async { receive.await.unwrap() }));
    assert_eq!(
        std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx))).await,
        Poll::Pending
    );
    let mut second = std::pin::pin!(flights.load(1, async { panic!("follower ran work") }));
    assert_eq!(
        std::future::poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx))).await,
        Poll::Pending
    );
    assert_eq!(flights.load(2, async { 9 }).await, Some(9));
    send.send(7).unwrap();
    assert_eq!(first.await, Some(7));
    assert_eq!(second.await, Some(7));
    assert_eq!(flights.load(1, async { 8 }).await, Some(8));
}

#[tokio::test]
async fn cancelling_a_follower_frees_its_slot_and_cancelling_the_leader_elects_another() {
    let flights = Flights::new();
    let mut successor = Box::pin(flights.load(1, async { 5 }));
    {
        let mut leader = std::pin::pin!(flights.load(1, pending()));
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(leader.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        for _ in 0..129 {
            let mut follower = std::pin::pin!(flights.load(1, pending()));
            assert!(
                std::future::poll_fn(|cx| Poll::Ready(follower.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
        }
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(successor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
    }
    assert_eq!(successor.await, Some(5));
}
