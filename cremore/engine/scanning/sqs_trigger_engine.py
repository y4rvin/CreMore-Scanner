"""SQS 트리거 전달 어댑터.

1. 지정된 큐에서 메시지 한 묶음을 받는다.
2. 서비스가 저장을 마친 메시지만 확인한다.
"""
from cremore.config import (
    TRIGGER_QUEUE_BATCH_SIZE,
    TRIGGER_QUEUE_VISIBILITY_SECONDS,
    TRIGGER_QUEUE_WAIT_SECONDS,
)


class SqsTriggerEngine:
    """
    ``poll_queue``가 읽는 대기열 인터페이스 뒤의 SQS 대기열

    ``receive()``는 ``{"id", "body", "attributes", "handle"}``를 10개까지 돌려주고, ``ack``는 그 일이 저장된 뒤 하나를
    정리한다.

    Args:
        client: SQS 클라이언트
        url: 대기열 URL
    """

    def __init__(self, client, url):
        self.client, self.url = client, url

    def receive(self):
        """
        메시지를 10개까지 받는다 (기다리지 않고, 받은 메시지는 60초 동안 숨긴다)

        Returns:
            list[dict]: {"id", "body", "attributes", "handle"}
        """
        response = self.client.receive_message(QueueUrl=self.url, MaxNumberOfMessages=TRIGGER_QUEUE_BATCH_SIZE,
                                               WaitTimeSeconds=TRIGGER_QUEUE_WAIT_SECONDS, VisibilityTimeout=TRIGGER_QUEUE_VISIBILITY_SECONDS)
        return [{"id": message.get("MessageId", ""), "body": message.get("Body", ""), "attributes": {},
                 "handle": message.get("ReceiptHandle")} for message in response.get("Messages", [])[:TRIGGER_QUEUE_BATCH_SIZE]]

    def ack(self, message):
        """
        메시지 하나를 지운다 (그 메시지가 만든 작업이 모두 저장된 뒤에만 부른다)

        Args:
            message: receive가 돌려준 메시지
        """
        self.client.delete_message(QueueUrl=self.url, ReceiptHandle=message["handle"])
