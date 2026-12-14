//! AWS trail 파일의 압축 전후 크기를 제한하고 신원 대조에 쓰는 필드만 반환한다.
use flate2::read::MultiGzDecoder;
use serde_json::{Map, Value};
use std::io::Read;
use zeroize::Zeroizing;

const LIMIT: usize = 50 * 1024 * 1024;

const PATHS: &[&[&str]] = &[
    &["eventID"],
    &["eventTime"],
    &["eventName"],
    &["eventSource"],
    &["awsRegion"],
    &["recipientAccountId"],
    &["eventCategory"],
    &["errorCode"],
    &["userIdentity", "arn"],
    &["userIdentity", "accessKeyId"],
    &["userIdentity", "sessionContext", "sessionIssuer", "arn"],
    &["userIdentity", "sessionContext", "sourceIdentity"],
    &[
        "userIdentity",
        "sessionContext",
        "attributes",
        "creationDate",
    ],
    &["responseElements", "accessKey", "accessKeyId"],
    &["responseElements", "credentials", "accessKeyId"],
    &["responseElements", "credentials", "expiration"],
    &["responseElements", "assumedRoleUser", "arn"],
    &["responseElements", "federatedUser", "arn"],
    &["responseElements", "sourceIdentity"],
    &["requestParameters", "roleArn"],
    &["requestParameters", "roleSessionName"],
    &["requestParameters", "sourceIdentity"],
];

fn project(record: &Value) -> Value {
    let mut result = Value::Object(Map::new());
    for path in PATHS {
        let Some(value) = path.iter().try_fold(record, |node, key| node.get(*key)) else {
            continue;
        };
        // 허용 필드에 객체를 숨겨 넣어도 중첩 내용은 내보내지 않는다.
        if !(value.is_string() || value.is_number() || value.is_boolean()) {
            continue;
        }
        let mut target = &mut result;
        for key in *path {
            target = &mut target[*key];
        }
        *target = value.clone();
    }
    result
}

/// gzip 멤버를 모두 읽되 제한을 한 바이트 넘는 즉시 중단한다. 오류에는 원문을 넣지 않는다.
pub fn records(bytes: &[u8], gzipped: bool) -> Result<String, &'static str> {
    if bytes.len() > LIMIT {
        return Err("LOG_SIZE_LIMIT");
    }
    let mut decoded = Zeroizing::new(Vec::new());
    let raw = if gzipped {
        MultiGzDecoder::new(bytes)
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|_| "CLOUDTRAIL_LOG_READ_FAILED")?;
        if decoded.len() > LIMIT {
            return Err("LOG_SIZE_LIMIT");
        }
        decoded.as_slice()
    } else {
        bytes
    };
    let doc: Value = serde_json::from_slice(raw).map_err(|_| "CLOUDTRAIL_LOG_READ_FAILED")?;
    let rows = doc["Records"]
        .as_array()
        .ok_or("CLOUDTRAIL_LOG_READ_FAILED")?;
    let projected: Vec<Value> = rows.iter().map(project).collect();
    serde_json::to_string(&projected).map_err(|_| "CLOUDTRAIL_LOG_READ_FAILED")
}
