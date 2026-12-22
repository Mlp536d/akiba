use akiba_core::framing::{FrameError, FrameKeys, MAX_FRAME, read_frame, write_frame};
use akiba_proto::phrase::{PhraseMsg, decode_frame, encode_frame};
use tokio::io::AsyncWriteExt;

const KEY: [u8; 32] = [7; 32];

fn hello(n: u8) -> PhraseMsg {
    PhraseMsg::Hello {
        commitment: [n; 32],
    }
}

#[test]
fn frames_are_bound_to_direction_and_order() {
    let (mut issuer_out, mut issuer_in) = FrameKeys::issuer(&KEY).split();
    let (mut joiner_out, mut joiner_in) = FrameKeys::joiner(&KEY).split();
    let frames: Vec<_> = (0..3)
        .map(|n| joiner_out.seal(&hello(n)).unwrap())
        .collect();

    // Out of order, replayed, or sent back to its author: refused.
    assert!(issuer_in.open(&frames[1]).is_err());
    assert!(issuer_in.open(&frames[0]).unwrap() == hello(0));
    assert!(issuer_in.open(&frames[0]).is_err());
    assert!(joiner_in.open(&frames[0]).is_err());
    assert!(issuer_in.open(&frames[1]).unwrap() == hello(1));

    // The announced sequence number is authenticated.
    let mut renumbered = decode_frame(&frames[1]).unwrap();
    renumbered.seq = 2;
    assert!(issuer_in.open(&encode_frame(&renumbered)).is_err());
    assert!(issuer_in.open(&frames[2]).unwrap() == hello(2));

    let back = issuer_out.seal(&hello(9)).unwrap();
    assert!(joiner_in.open(&back).unwrap() == hello(9));

    // Another phrase, another key.
    let (_, mut other) = FrameKeys::issuer(&[8; 32]).split();
    assert!(other.open(&frames[0]).is_err());
}

#[test]
fn every_byte_of_a_frame_is_checked() {
    let (mut out, _) = FrameKeys::joiner(&KEY).split();
    let frame = out.seal(&hello(1)).unwrap();
    for i in 0..frame.len() {
        let (_, mut input) = FrameKeys::issuer(&KEY).split();
        let mut bad = frame.clone();
        bad[i] ^= 1;
        assert!(input.open(&bad).is_err(), "byte {i}");
    }
}

#[tokio::test]
async fn length_prefix_is_bounded() {
    let (mut a, mut b) = tokio::io::duplex(256 * 1024);
    write_frame(&mut a, b"abc").await.unwrap();
    write_frame(&mut a, &vec![1; MAX_FRAME]).await.unwrap();
    assert!(matches!(
        write_frame(&mut a, &vec![1; MAX_FRAME + 1]).await,
        Err(FrameError::TooLarge)
    ));
    assert_eq!(read_frame(&mut b).await.unwrap(), b"abc");
    assert_eq!(read_frame(&mut b).await.unwrap().len(), MAX_FRAME);

    // Refused on the length alone: the rest is never waited for.
    a.write_all(&(MAX_FRAME as u32 + 1).to_be_bytes())
        .await
        .unwrap();
    assert!(matches!(
        read_frame(&mut b).await,
        Err(FrameError::TooLarge)
    ));

    a.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
    drop(a);
    assert!(matches!(read_frame(&mut b).await, Err(FrameError::Closed)));
}
