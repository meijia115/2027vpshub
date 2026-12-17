CREATE TABLE firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proto TEXT NOT NULL CHECK (proto IN ('tcp', 'udp', 'tcp+udp')),
    port_range TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
    comment TEXT NOT NULL DEFAULT '',
    locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE (proto, port_range, action)
);

CREATE TABLE traffic_monthly (
    month_key TEXT PRIMARY KEY,
    rx_bytes INTEGER NOT NULL DEFAULT 0 CHECK (rx_bytes >= 0),
    tx_bytes INTEGER NOT NULL DEFAULT 0 CHECK (tx_bytes >= 0),
    last_nic TEXT NOT NULL DEFAULT '',
    last_nic_rx INTEGER NOT NULL DEFAULT 0 CHECK (last_nic_rx >= 0),
    last_nic_tx INTEGER NOT NULL DEFAULT 0 CHECK (last_nic_tx >= 0),
    updated_at INTEGER NOT NULL
);
