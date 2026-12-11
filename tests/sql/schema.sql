-- The tables SQL rules read, reduced to the columns rules use. Loaded into clickhouse-local
-- for tests; the full definitions live in the lab's private infrastructure repo.

CREATE DATABASE IF NOT EXISTS logs;
CREATE DATABASE IF NOT EXISTS lab;

CREATE TABLE logs.auditd
(
    timestamp    DateTime64(3, 'UTC'),
    ingested_at  DateTime64(3, 'UTC'),
    record_type  LowCardinality(String),
    ses          UInt32,
    raw          String
) ENGINE = Memory;

CREATE TABLE lab.ssh_source_allowlist
(
    address  String,
    note     String
) ENGINE = Memory;
