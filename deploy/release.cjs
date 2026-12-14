// 이 워크플로 실행이 만든 이미지만 묶는다. 레지스트리는 조회하지 않는다.
const { mkdirSync, readFileSync, writeFileSync } = require("node:fs");
const path = require("node:path");

const components = ["api", "worker", "web"];
function prepareRelease(repository, sha, artifacts, destination) {
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) || !/^[a-f0-9]{40}$/.test(sha)) {
    throw new Error("Invalid release repository or source SHA");
  }
  const images = {};
  for (const component of components) {
    const record = JSON.parse(readFileSync(path.join(artifacts, `release-image-${component}`, `${component}.json`), "utf8"));
    const expected = `ghcr.io/${repository.toLowerCase()}-${component}`;
    if (record.component !== component || record.image !== expected || record.sha !== sha ||
        typeof record.digest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(record.digest)) {
      throw new Error(`Invalid signed image reference for ${component}`);
    }
    images[component] = `${expected}@${record.digest}`;
  }
  mkdirSync(destination, { recursive: true });
  const service = (name, image) =>
    `  ${name}:\n    image: ${image}\n    build: !reset null\n    pull_policy: always\n`;
  const header = "# Generated from this release's signed images. Apply after all other overlays.\nservices:\n";
  writeFileSync(path.join(destination, "compose.release.yml"), header +
    "# arm64 hosts: build api/worker/web locally; their release images are amd64 only.\n" +
    components.map(name => service(name, images[name])).join("") +
    service("slack-events", images.worker));
  // Caddy는 넣지 않는다: 기본 스택에 없고, 사내 주소 오버레이(compose.public.yml)가 공식 이미지를 digest로 고정한다
  // 파일을 따로 두어, 핵심만 쓸 때 선택 서비스가 켜지지 않게 한다.
  for (const [file, name] of [["siem", "siem"]]) {
    writeFileSync(path.join(destination, `compose.release.${file}.yml`), header + service(name, images.worker));
  }
  // Kubernetes 차트 값: 차트의 images를 이 릴리스의 서명 이미지로 덮는다(Caddy·PostgreSQL은 차트가 digest로 고정한 값 그대로)
  const chart = { api: images.api, worker: images.worker, web: images.web };
  writeFileSync(path.join(destination, "helm-values.release.yaml"),
    "# Generated from this release's signed images. helm install ... -f helm-values.release.yaml\nimages:\n" +
    Object.entries(chart).map(([name, image]) => `  ${name}: ${image}\n`).join(""));
  writeFileSync(path.join(destination, "release-images.json"), JSON.stringify({ repository, sha, images }, null, 2) + "\n");
  return { images };
}
module.exports = { prepareRelease };
if (require.main === module) {
  if (process.argv.length !== 6) throw new Error("Usage: node release.cjs REPOSITORY SHA ARTIFACTS DESTINATION");
  prepareRelease(...process.argv.slice(2));
}
