"""Preserve all source occurrences without multiplying credential identities."""

from copy import copy


def aggregate_occurrences(detections, kind=None):
    """
    Group repeated rules for a resource; the cache keeps the original results.

    kind(credential_type, provider)가 있으면 같은 값의 일반 종류 결과('generic')를 이 리소스의 서비스 종류 결과('service',
    종류 이름 순 첫째)에 모은다: 그 자리는 서비스 결과의 occurrences·matched_rules에 들어가고 일반 결과는 따로 남기지 않는다.
    """
    services = {}
    for item in detections if kind is not None else ():
        if kind(item.credential_type, item.provider) == 'service':
            services.setdefault(item.fingerprint, set()).add(item.credential_type)
    observations, grouped = {}, {}
    for item in detections:
        identity = (item.fingerprint, item.credential_type)
        gathered = item.fingerprint in services and kind(item.credential_type, item.provider) == 'generic'
        if gathered:
            identity = (item.fingerprint, min(services[item.fingerprint]))
        observations.setdefault(identity, []).append(item)
        if not gathered:
            grouped.setdefault((*identity, item.extra_safe_data.get('catalog_id')), item)
    output = []
    for identity, representative in grouped.items():
        items = observations[identity[:2]]
        result = copy(representative)
        result.extra_safe_data = dict(result.extra_safe_data)
        occurrences, seen = [], set()
        for item in items:
            coordinates = (item.line_number, item.start_byte, item.end_byte,
                           item.source_member, item.span_kind, item.decoder_type,
                           item.extra_safe_data.get('decoded_start_byte'),
                           item.extra_safe_data.get('decoded_end_byte'),
                           item.extra_safe_data.get('decoded_line_number'))
            if coordinates in seen:
                continue
            seen.add(coordinates)
            occurrences.append(dict(zip(('line_number', 'start_byte', 'end_byte',
                'source_member', 'span_kind', 'decoder_type', 'decoded_start_byte',
                'decoded_end_byte', 'decoded_line_number'), coordinates)))
        result.extra_safe_data['occurrences'] = occurrences
        result.extra_safe_data['matched_rules'] = sorted({x.extra_safe_data['catalog_id']
            for x in items if x.extra_safe_data.get('catalog_id')})
        # 문자열 근거(비밀번호 색인)는 제 종류의 결과에서만 읽는다: 모은 일반 결과의 근거를 서비스 결과의 근거로 쓰지 않는다
        trusted = next((x for x in items if x.credential_type == representative.credential_type
                        and x.extra_safe_data.get('index_eligible')), None)
        result.extra_safe_data['index_eligible'] = trusted is not None
        if trusted:
            key_id = (trusted.extra_safe_data.get('issuer_comparison') or {}).get('key_id')
            if key_id:
                result.extra_safe_data['issuer_comparison'] = {
                    **(result.extra_safe_data.get('issuer_comparison') or {}), 'key_id': key_id}
            for field in ('literal_basis', 'index_policy'):
                if field in trusted.extra_safe_data:
                    result.extra_safe_data[field] = trusted.extra_safe_data[field]
        output.append(result)
    return output
