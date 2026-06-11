-- schema.sql - Incident Response Database Schema

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Incidents table (raw alerts)
CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_id VARCHAR(50) UNIQUE NOT NULL,
    alert_text TEXT NOT NULL,
    service VARCHAR(100) NOT NULL,
    severity_hint VARCHAR(20),
    incident_class VARCHAR(50),
    classification_confidence DECIMAL(4,3),
    impact_summary TEXT,
    automation_safe BOOLEAN DEFAULT FALSE,
    requires_human_review BOOLEAN DEFAULT TRUE,
    overall_confidence DECIMAL(4,3),
    status VARCHAR(50) DEFAULT 'open',  -- open, in_progress, resolved, closed
    learned BOOLEAN DEFAULT FALSE,
    source VARCHAR(50) DEFAULT 'api',
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    resolved_at TIMESTAMP WITH TIME ZONE,
    time_to_resolve_minutes INTEGER
);

-- Probable causes table
CREATE TABLE probable_causes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_id UUID REFERENCES incidents(id),
    cause TEXT NOT NULL,
    confidence DECIMAL(4,3),
    evidence TEXT,
    historical_precedent VARCHAR(50),
    was_correct BOOLEAN,  -- Filled in during post-incident review
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Recommended steps table
CREATE TABLE recommended_steps (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    incident_id UUID REFERENCES incidents(id),
    action TEXT NOT NULL,
    automation_safe BOOLEAN DEFAULT FALSE,
    requires_approval BOOLEAN DEFAULT TRUE,
    estimated_time VARCHAR(20),
    runbook_link VARCHAR(255),
    executed BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
