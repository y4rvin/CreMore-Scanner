"""명시적으로 등록한 내장 콘텐츠 소스 모듈(AWS S3·GitHub·Notion·GitLab·Subversion·S3 호환·Jenkins·Teams·Gitea·Forgejo·Bitbucket·EC2 서버): 계약을 import해도 실행 중 입출력은 없다"""

import cremore.engine.aws.s3_compatible_source_engine as s3_compatible
import cremore.engine.aws.s3_source_engine as aws
import cremore.engine.aws.server_source_engine as ec2
import cremore.engine.bitbucket.source_engine as bitbucket
import cremore.engine.gitea.source_engine as gitea
import cremore.engine.github.repository_source_engine as github
import cremore.engine.gitlab.project_source_engine as gitlab
import cremore.engine.jenkins.job_source_engine as jenkins
import cremore.engine.notion.page_source_engine as notion
import cremore.engine.svn.source_engine as svn
import cremore.engine.teams.team_source_engine as teams

# 공개 소스·작업 순서는 기능 표시 순서와 따로 지킨다
PROVIDERS = {module.PROVIDER: module for module in (aws, github, notion, gitlab, svn, s3_compatible, jenkins, teams, gitea, bitbucket, ec2)}
BY_SOURCE = {module.SOURCE_TYPE: module for module in PROVIDERS.values()}
BY_JOB_KIND = {kind: module for module in PROVIDERS.values() for kind in module.JOB_KINDS}
BY_RESOURCE_TYPE = {kind: module for module in PROVIDERS.values() for kind in module.RESOURCE_TYPES}
SOURCE_CAPABILITIES = [module.CAPABILITY for module in sorted(PROVIDERS.values(), key=lambda module: module.CAPABILITY_ORDER)]
