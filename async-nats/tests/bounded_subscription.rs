// Copyright 2020-2022 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{num::NonZeroUsize, time::Duration};

use async_nats::BoundedDelivery;
use futures_util::StreamExt;
use tokio::time::timeout;

#[tokio::test]
async fn subscription_reports_oversized_delivery_and_reads_the_next_message() {
    let server = nats_server::run_basic_server();
    let client = async_nats::connect(server.client_url()).await.unwrap();
    let limit = NonZeroUsize::new(1024).unwrap();
    let mut ordinary = client.subscribe("delivery").await.unwrap();
    let mut subscriber = client
        .subscribe_with_jetstream_delivery_limit("delivery", limit)
        .await
        .unwrap();
    client.flush().await.unwrap();

    let payload = vec![b'x'; 128 * 1024];
    client
        .publish_with_reply("delivery", "ack", payload.into())
        .await
        .unwrap();
    client.publish("delivery", "next".into()).await.unwrap();

    let oversized = timeout(Duration::from_secs(5), subscriber.next())
        .await
        .unwrap()
        .unwrap();
    let BoundedDelivery::Oversized(oversized) = oversized else {
        panic!("the subscription should report the oversized delivery without its body");
    };
    assert_eq!(oversized.subject.as_str(), "delivery");
    assert_eq!(oversized.reply.as_str(), "ack");
    assert_eq!(
        oversized.length,
        128 * 1024 + "delivery".len() + "ack".len()
    );
    assert_eq!(oversized.limit, limit);
    assert_eq!(oversized.header_bytes, 0);
    assert_eq!(oversized.payload_bytes, 128 * 1024);

    let ordinary_message = timeout(Duration::from_secs(5), ordinary.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ordinary_message.payload.len(), oversized.payload_bytes);

    let next = timeout(Duration::from_secs(5), subscriber.next())
        .await
        .unwrap()
        .unwrap();
    let BoundedDelivery::Message(next) = next else {
        panic!("the following frame should arrive whole");
    };
    assert_eq!(&next.payload[..], b"next");
}
