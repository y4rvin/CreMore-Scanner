"""
켰을 때만 읽는 IVS 발급 값(스트림 키)

승인한 채널의 스트림 키 값을 읽어 지문만 발급 근거(ISSUED)로 남긴다. 쪽마다, 호출마다 앞뒤로 승인을 다시 확인한다.
"""
from __future__ import annotations

import re

from cremore.config import (
    AWS_IVS_CHANNEL_PAGE_SIZE,
    AWS_IVS_STREAM_KEY_PAGE_SIZE,
)

OPERATIONS = {"ivs_stream_keys": "LIST_IVS_STREAM_KEYS"}
SERVICES = {"ivs_stream_keys": "ivs"}


def _scoped(run, parent, fn):
    """예산을 쓴 요청 안에서 리소스 승인을 호출 앞뒤로 확인(모든 쪽 포함)"""
    def read(**kwargs):
        if not run.approved(parent):
            raise ValueError("RESOURCE_NOT_APPROVED")
        response = fn(**kwargs)
        run.check()
        if not run.approved(parent):
            raise ValueError("RESOURCE_NOT_APPROVED")
        return response
    return read


def _ivs(run, client, region, now):
    """승인한 IVS 채널마다 스트림 키 값의 발급 지문"""
    from cremore.engine.aws.inventory_value_engine import partition

    prefix = f"arn:{partition(region)}:ivs:{region}:{run.account}:"
    if not any(arn.startswith(prefix + "channel/") and run.approved(arn)
               for arn in run.spec.service_resource_arns):
        return
    for channel in run.pages(client.list_channels, "channels", "nextToken", "nextToken", maxResults=AWS_IVS_CHANNEL_PAGE_SIZE):
        def read_channel(channel=channel):
            parent = channel.get("arn", "")
            if not re.fullmatch(re.escape(prefix) + r"channel/[A-Za-z0-9-]{1,64}", parent):
                raise ValueError("IVS_CHANNEL_INVALID")
            if not run.approved(parent):
                return
            for summary in run.pages(_scoped(run, parent, client.list_stream_keys), "streamKeys", "nextToken",
                                     "nextToken", channelArn=parent, maxResults=AWS_IVS_STREAM_KEY_PAGE_SIZE):
                def read_key(summary=summary):
                    arn = summary.get("arn", "")
                    if (not re.fullmatch(re.escape(prefix) + r"stream-key/[A-Za-z0-9-]{1,64}", arn)
                            or summary.get("channelArn") != parent):
                        raise ValueError("IVS_KEY_SCOPE_MISMATCH")
                    key = run.call(_scoped(run, parent, client.get_stream_key), arn=arn).get("streamKey", {})
                    if key.get("arn") != arn or key.get("channelArn") != parent:
                        raise ValueError("IVS_KEY_SCOPE_MISMATCH")
                    digest, key_id = run.value(key.pop("value", None))
                    run.add(reference=arn, region=region, evidence="ISSUED", credential_type="AWS_IVS_STREAM_KEY",
                            identifier=arn.rsplit("/", 1)[1], state="UNKNOWN",
                            issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                            aws_resource={"parent_arn": parent, "resource_arn": arn})
                run.row(read_key)
        run.row(read_channel)


COLLECTORS = {"ivs_stream_keys": _ivs}
