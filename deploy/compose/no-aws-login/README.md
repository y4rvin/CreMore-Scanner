`.env`에 `AWS_CONFIG_DIR`을 정하지 않았을 때 api·worker의 `~/.aws`에 붙는 빈 자리표시 폴더다(`compose.management.yml`). 내 AWS CLI 로그인을 쓰려면 `AWS_CONFIG_DIR`을 그 폴더로 정한다. 이 폴더에 자격증명을 넣지 않는다.
