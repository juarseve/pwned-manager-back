CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TYPE user_status AS ENUM ('active', 'suspended', 'pending_verification');
CREATE TYPE share_status AS ENUM ('pending', 'claimed', 'rejected');
CREATE TYPE item_type AS ENUM ('login', 'card', 'note');

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) UNIQUE NOT NULL,
    
    auth_hash VARCHAR(255) NOT NULL,    
    salt VARCHAR(255) NOT NULL,     
    
    -- Asymetric encription
    public_key TEXT NOT NULL,          
    encrypted_private_key TEXT NOT NULL,
    
    status user_status DEFAULT 'active',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    
    device_name VARCHAR(100),
    device_id VARCHAR(255)  NOT NULL UNIQUE, -- device fingerprint
    last_ip VARCHAR(45),     
    
    is_revoked BOOLEAN DEFAULT FALSE,
    last_active_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE vault_items (
    id TEXT PRIMARY KEY, --SQLite compatible
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    
    item_type item_type NOT NULL DEFAULT 'login',

    service_name VARCHAR(255), -- visible data for UI
    
    -- Encrypted data
    ciphertext TEXT NOT NULL, 
    iv VARCHAR(255) NOT NULL,
    auth_tag VARCHAR(64),

    -- Security info
    is_breached BOOLEAN DEFAULT FALSE,
    last_check_date TIMESTAMP WITH TIME ZONE,

    -- Sync params
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    deleted_at TIMESTAMP WITH TIME ZONE, -- Soft delete

    -- Audit params
    created_by_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    updated_by_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    
    -- Validate updated_at >= created_at
    CONSTRAINT vault_items_timestamp_order CHECK (updated_at >= created_at)

);

CREATE TABLE items_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    
    -- Previous item state
    ciphertext TEXT NOT NULL,
    iv VARCHAR(64) NOT NULL,
    auth_tag VARCHAR(64),
    
    changed_by_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    archived_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE shared_packages (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_email VARCHAR(255) NOT NULL,
    recipient_id UUID REFERENCES users(id) ON DELETE SET NULL,
    
    -- Sending payload
    encrypted_data TEXT NOT NULL, 
    
    status share_status DEFAULT 'pending',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);


CREATE TABLE categories (
    id SERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    
    name VARCHAR(255) NOT NULL,
    icon VARCHAR(50),
    color VARCHAR(7),
    
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    CONSTRAINT categories_unique_per_user UNIQUE(user_id, name)
);

CREATE TABLE breaches (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vault_item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
    
    breach_name VARCHAR(255) NOT NULL,
    breach_date DATE,
    description TEXT,
    data_classes TEXT,  -- JSON stringified array: ["Email", "Password"]
    
    detected_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Identity indexes
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_devices_user ON devices(user_id);
CREATE INDEX idx_devices_device_id ON devices(device_id);

-- Sync indexes
CREATE INDEX idx_vault_items_user ON vault_items(user_id);
CREATE INDEX idx_vault_items_updated_at ON vault_items(user_id, updated_at);
CREATE INDEX idx_vault_items_created_at ON vault_items(user_id, created_at);
CREATE INDEX idx_vault_items_deleted_at ON vault_items(deleted_at) WHERE deleted_at IS NOT NULL;

-- Search and UI indexes
CREATE INDEX idx_vault_items_service_name ON vault_items(service_name);
CREATE INDEX idx_vault_items_is_breached ON vault_items(is_breached);

-- Relation indexes
CREATE INDEX idx_items_history_item ON items_history(item_id);
CREATE INDEX idx_breaches_item ON breaches(vault_item_id);
CREATE INDEX idx_shared_packages_sender ON shared_packages(sender_id);
CREATE INDEX idx_shared_packages_recipient ON shared_packages(recipient_email);
CREATE INDEX idx_categories_user ON categories(user_id);