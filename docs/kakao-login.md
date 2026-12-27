# 카카오 로그인 로컬 설정

아직 실제 카카오 연동과 배포 환경은 검증되지 않았습니다.

1. 카카오 디벨로퍼스에서 앱을 만들고 카카오 로그인을 활성화합니다.
2. Redirect URI에 `http://localhost:8080/login/oauth2/code/kakao`를 등록합니다.
3. 로컬 MySQL DB를 준비하고 `MOOUR_DB_URL`, `MOOUR_DB_USER`, `MOOUR_DB_PASSWORD`를 설정합니다. 예: URL은 `jdbc:mysql://localhost:3306/moour`.
4. `KAKAO_CLIENT_ID`(REST API 키), `KAKAO_CLIENT_SECRET`, 충분히 무작위인 32바이트 이상의 `MOOUR_JWT_SECRET`을 로컬 환경 변수로 설정합니다. 실제 값을 저장소나 대화에 올리지 마세요.
5. 백엔드와 프론트엔드를 실행하고 `http://localhost:5173`에서 로그인합니다.

API 접근 토큰은 기본 15분, 재발급 토큰은 기본 7일로 설정한 초기값입니다. 각각 `MOOUR_ACCESS_MINUTES`, `MOOUR_REFRESH_DAYS`로 변경할 수 있습니다. 로그아웃하면 현재 재발급 토큰을 무효화하지만 기존 Access Token은 만료될 때까지 유효합니다.

재발급 토큰은 HttpOnly 쿠키로 전달하고 DB에는 해시만 저장합니다. 재발급과 로그아웃은 CSRF 검증을 받습니다. 초기 닉네임 설정, 회원 탈퇴, 카카오 연결 해제는 아직 구현하지 않았습니다.

개발 기본 설정은 HTTP 로컬 환경용입니다. 운영 시 HTTPS, `MOOUR_COOKIE_SECURE=true`, 도메인·프록시·DB 마이그레이션, 키 관리와 장애 대응을 별도로 설정하고 검증해야 합니다.
