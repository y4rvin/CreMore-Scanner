"""온보딩의 요청 예산과 SDK 호출을 연결한다.

1. 작업을 부르기 전에 승인·예산을 확인한다.
2. paginator도 쪽마다 같은 확인을 실행한다.
"""

class BoundClient:
    """SaaS·클라우드 호출마다 before_request를 먼저 거치는 client 래퍼"""

    def __init__(self, client, context):
        self.client, self.context = client, context

    def __getattr__(self, name):
        call = getattr(self.client, name)
        if name == "get_paginator":
            return lambda *args, **kwargs: BoundPaginator(call(*args, **kwargs), self.context)
        if not callable(call):
            return call

        def bounded(*args, **kwargs):
            if self.context.before_request:
                self.context.before_request()
            return call(*args, **kwargs)
        return bounded


class BoundPaginator:
    """쪽마다 before_request를 먼저 거치는 paginator 래퍼"""

    def __init__(self, paginator, context):
        self.paginator, self.context = paginator, context

    def paginate(self, **kwargs):
        """쪽마다 요청 승인을 확인하면서 SaaS·클라우드의 다음 응답을 읽는다.

        Args:
            **kwargs: SDK paginator에 그대로 전달할 조회 조건.

        Returns:
            Iterator: 승인·예산 확인을 통과한 페이지 응답을 차례로 내는 반복자.
        """
        pages = iter(self.paginator.paginate(**kwargs))
        while True:
            if self.context.before_request:
                self.context.before_request()
            try:
                yield next(pages)
            except StopIteration:
                return
