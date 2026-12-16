-- Local development fixture mirroring the analyzed vmail PostgreSQL schema
-- (account.csv, aliases.cvs, domain.cvs).
--
-- Dev login password for all sample accounts below: DevPassword!2026

CREATE SCHEMA IF NOT EXISTS vmail;

CREATE TABLE IF NOT EXISTS vmail.domains (
    id     SERIAL PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS vmail.accounts (
    id                   SERIAL PRIMARY KEY,
    username             VARCHAR(64)  NOT NULL,
    domain               VARCHAR(255) NOT NULL REFERENCES vmail.domains(domain),
    password             VARCHAR(255) NOT NULL,
    quota                INTEGER      NOT NULL DEFAULT 0,
    enabled              BOOLEAN      NOT NULL DEFAULT FALSE,
    sendonly             BOOLEAN      NOT NULL DEFAULT FALSE,
    prefix               VARCHAR(32)  NOT NULL DEFAULT '',
    max_aliases          INTEGER      NOT NULL DEFAULT 20 CHECK (max_aliases >= 0),
    admin                BOOLEAN      NOT NULL DEFAULT FALSE,
    must_change_password BOOLEAN      NOT NULL DEFAULT FALSE,
    totp_secret          VARCHAR(255) NOT NULL DEFAULT '',
    totp_last_step       BIGINT       NOT NULL DEFAULT 0,
    UNIQUE (username, domain)
);

CREATE TABLE IF NOT EXISTS vmail.aliases (
    id                   SERIAL PRIMARY KEY,
    source_username      VARCHAR(64),
    source_domain        VARCHAR(255) NOT NULL REFERENCES vmail.domains(domain),
    destination_username VARCHAR(64)  NOT NULL,
    destination_domain   VARCHAR(255) NOT NULL,
    enabled              BOOLEAN      NOT NULL DEFAULT FALSE,
    UNIQUE (source_username, source_domain, destination_username, destination_domain)
);

CREATE TABLE IF NOT EXISTS vmail.tlspolicies (
    id     SERIAL PRIMARY KEY,
    domain VARCHAR(255) NOT NULL UNIQUE,
    policy VARCHAR(32)  NOT NULL CHECK (policy IN ('none', 'may', 'encrypt', 'dane', 'dane-only', 'fingerprint', 'verify', 'secure')),
    params VARCHAR(255)
);

INSERT INTO vmail.domains (id, domain) VALUES
    (2, 'example.net'),
    (3, 'example.com')
ON CONFLICT (domain) DO NOTHING;

INSERT INTO vmail.accounts (id, username, domain, password, quota, enabled, sendonly, prefix, max_aliases, admin, must_change_password) VALUES
    (5, 'system_client', 'example.net', '{SHA512-CRYPT}$6$TuxNetDevSalt001$C4AWa/CHXNj9mUu6WlGxf8I2lJiMFVSK1SxeeWzdvyCEcmobiuwU3EOcIEyASrx2B.qu0tu.Z0MkHl1Plfvq81', 1,    TRUE, TRUE,  '',    0,  FALSE, FALSE),
    (6, 'lukas.weber',   'example.net', '{SHA512-CRYPT}$6$TuxNetDevSalt001$C4AWa/CHXNj9mUu6WlGxf8I2lJiMFVSK1SxeeWzdvyCEcmobiuwU3EOcIEyASrx2B.qu0tu.Z0MkHl1Plfvq81', 2048, TRUE, FALSE, 'lw-', 20, FALSE, FALSE),
    (2, 'alex.meier',    'example.net', '{SHA512-CRYPT}$6$TuxNetDevSalt001$C4AWa/CHXNj9mUu6WlGxf8I2lJiMFVSK1SxeeWzdvyCEcmobiuwU3EOcIEyASrx2B.qu0tu.Z0MkHl1Plfvq81', 2048, TRUE, FALSE, 'am-', 20, TRUE,  FALSE),
    (7, 'clara.fischer', 'example.net', '{SHA512-CRYPT}$6$TuxNetDevSalt001$C4AWa/CHXNj9mUu6WlGxf8I2lJiMFVSK1SxeeWzdvyCEcmobiuwU3EOcIEyASrx2B.qu0tu.Z0MkHl1Plfvq81', 2048, TRUE, FALSE, 'cf-', 20, FALSE, FALSE)
ON CONFLICT (username, domain) DO NOTHING;

INSERT INTO vmail.aliases (source_username, source_domain, destination_username, destination_domain, enabled) VALUES
    ('cf-invoices',        'example.net', 'clara.fischer', 'example.net', TRUE),
    ('ticket',             'example.net', 'clara.fischer', 'example.net', TRUE),
    ('newsletter-archive', 'example.net', 'clara.fischer', 'example.net', TRUE),
    ('am-ebooks',          'example.net', 'alex.meier',    'example.net', TRUE),
    ('postmaster',         'example.net', 'alex.meier',    'example.net', TRUE)
ON CONFLICT (source_username, source_domain, destination_username, destination_domain) DO NOTHING;

INSERT INTO vmail.tlspolicies (domain, policy, params) VALUES
    ('gmx.de',  'encrypt', NULL),
    ('web.de',  'dane-only', NULL)
ON CONFLICT (domain) DO NOTHING;

SELECT setval(pg_get_serial_sequence('vmail.domains', 'id'),      COALESCE((SELECT MAX(id) FROM vmail.domains), 1));
SELECT setval(pg_get_serial_sequence('vmail.accounts', 'id'),     COALESCE((SELECT MAX(id) FROM vmail.accounts), 1));
SELECT setval(pg_get_serial_sequence('vmail.aliases', 'id'),     COALESCE((SELECT MAX(id) FROM vmail.aliases), 1));
SELECT setval(pg_get_serial_sequence('vmail.tlspolicies', 'id'), COALESCE((SELECT MAX(id) FROM vmail.tlspolicies), 1));
