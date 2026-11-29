-- Warden history: gate reports, AI contract explanations and on-chain attestations.
-- Applied by `warden db migrate` (direct connection, one transaction per file).

create table projects (
  id          bigint generated always as identity primary key,
  -- sha256 of the git remote URL (or of the project directory when there is none):
  -- identifies the project across machines without storing local paths.
  key         text not null unique check (key ~ '^[0-9a-f]{64}$'),
  name        text not null,
  created_at  timestamptz not null default now()
);

create table reports (
  id           bigint generated always as identity primary key,
  project_id   bigint not null references projects (id) on delete cascade,
  name         text not null,                      -- file name in .warden/reports/
  report_hash  text not null check (report_hash ~ '^[0-9a-f]{64}$'), -- sha256 of the file (what attestations record)
  gate         text not null,
  verdict      text not null check (verdict in ('PASS', 'BLOCKED')),
  fail_on      text not null,
  ran_at       timestamptz not null,
  git_commit   text,
  git_branch   text,
  git_dirty    boolean,
  critical     integer not null default 0,
  high         integer not null default 0,
  medium       integer not null default 0,
  low          integer not null default 0,
  info         integer not null default 0,
  total        integer not null default 0,
  deploy_ran   boolean,
  deploy_exit  integer,
  report       jsonb not null,                     -- the report, with absolute local paths removed
  stored_at    timestamptz not null default now(),
  unique (project_id, name)
);
create index reports_project_ran_at on reports (project_id, ran_at desc);
create index reports_hash on reports (report_hash);

create table explanations (
  id            bigint generated always as identity primary key,
  project_id    bigint not null references projects (id) on delete cascade,
  created_at    timestamptz not null default now(),
  provider      text,
  model         text,
  programs      integer not null,
  overall_risk  text,                              -- worst overall_risk across programs
  drain_paths   integer not null default 0,
  data          jsonb not null
);
create index explanations_project_created on explanations (project_id, created_at desc);

create table attestations (
  address      text not null,                      -- the attestation PDA
  network      text not null,                      -- the same PDA can exist on several networks
  program_id   text not null,
  scanner      text not null,
  report_hash  text not null check (report_hash ~ '^[0-9a-f]{64}$'),
  target_hash  text not null,
  critical     integer not null,
  high         integer not null,
  medium       integer not null,
  low          integer not null,
  info         integer not null,
  created_at   timestamptz not null,               -- on-chain clock time
  signature    text,                               -- reported by the dashboard after sending
  synced_at    timestamptz not null default now(),
  primary key (network, address)
);
create index attestations_scanner on attestations (scanner, network, created_at desc);
create index attestations_report_hash on attestations (report_hash);
