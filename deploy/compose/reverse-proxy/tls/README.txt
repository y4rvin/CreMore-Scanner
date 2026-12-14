HTTPS 앞단(Caddy, compose.public.yml)이 쓸 회사 인증서를 둘 자리다. 이 폴더는 비어 있는 자리표시이고 인증서는 Git에 올리지 않는다.
회사 인증서를 쓰려면 다른 폴더에 fullchain.pem(체인 포함)·privkey.pem을 두고 .env에 적는다.
  PUBLIC_TLS=files
  PUBLIC_TLS_DIR=/etc/cremore/public-tls
  PUBLIC_HOST=<인증서의 이름>
