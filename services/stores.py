import os
from typing import List, Dict, Any
from mem0 import MemoryClient
from dotenv import load_dotenv

load_dotenv()

class VectorStore:
    """Vector Store backed by Mem0."""
    def __init__(self):
        self.client = MemoryClient()
        self.user_id = "system_agent"
        
    async def similarity_search(self, query: str, filters: Dict[str, Any] = None, limit: int = 5) -> List[Dict[str, Any]]:
        """Search Mem0 for past incidents."""
        try:
            results = self.client.search(query=query, user_id=self.user_id, limit=limit)
            
            incidents = []
            for res in results:
                metadata = res.get('metadata', {})
                # Filter out anything not related to the requested service if specified
                if filters and "service" in filters and metadata.get("service") != filters["service"]:
                    continue
                    
                incidents.append({
                    "incident_id": metadata.get("incident_id", "UNKNOWN"),
                    "alert_text": res.get("memory", ""),
                    "service": metadata.get("service", "unknown")
                })
                
            return incidents
        except Exception as e:
            print(f"Warning: Mem0 search failed: {e}")
            return []

import asyncio
from database.db import get_db_connection

class IncidentStore:
    """Incident Store for database operations."""
    
    async def get_resolution(self, incident_id: str) -> Dict[str, Any]:
        """Fetch incident resolution details from PostgreSQL."""
        def _fetch():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            SELECT impact_summary as summary, time_to_resolve_minutes as time_to_resolve, status, incident_class
                            FROM incidents WHERE incident_id = %s
                        """, (incident_id,))
                        row = cur.fetchone()
                        if row and row['status'] == 'resolved':
                            return {
                                "summary": row['summary'],
                                "time_to_resolve": f"{row['time_to_resolve']}m" if row['time_to_resolve'] else "Unknown",
                                "had_issues": False
                            }
            except Exception as e:
                print(f"DB Error: {e}")
            return {"summary": "Unknown", "had_issues": False}
        
        return await asyncio.to_thread(_fetch)

    async def save_incident(self, response: Dict[str, Any], request_data: Dict[str, Any]):
        """Save analysis results to PostgreSQL."""
        def _save():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        # Insert incident
                        cur.execute("""
                            INSERT INTO incidents 
                            (incident_id, alert_text, service, severity_hint, incident_class, 
                             impact_summary, automation_safe, requires_human_review, overall_confidence, source)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (incident_id) DO NOTHING RETURNING id
                        """, (
                            response['incident_id'], request_data['alert_text'], request_data['service'], 
                            request_data.get('severity_hint'), response['incident_class'], 
                            response['impact_summary'], response['automation_safe'],
                            response['requires_human_review'], response['confidence'],
                            request_data.get('source', 'api')
                        ))
                        
                        row = cur.fetchone()
                        if not row:
                            cur.execute("SELECT id FROM incidents WHERE incident_id = %s", (response['incident_id'],))
                            row = cur.fetchone()
                        
                        if not row:
                            return
                        inc_pk = row['id']
                        
                        # Insert probable causes
                        for cause in response['probable_causes']:
                            cur.execute("""
                                INSERT INTO probable_causes
                                (incident_id, cause, confidence, evidence, historical_precedent)
                                VALUES (%s, %s, %s, %s, %s)
                            """, (inc_pk, cause['cause'], cause.get('confidence', 0.0), cause['evidence'], cause.get('historical_precedent')))
                        
                        # Insert steps
                        for step in response['next_steps']:
                            cur.execute("""
                                INSERT INTO recommended_steps
                                (incident_id, action, automation_safe, requires_approval, estimated_time)
                                VALUES (%s, %s, %s, %s, %s)
                            """, (inc_pk, step['action'], step.get('automation_safe', False), step.get('requires_approval', True), step.get('estimated_time')))
                    conn.commit()
            except Exception as e:
                print(f"Error saving to DB: {e}")
                
        await asyncio.to_thread(_save)
        
    async def get_incident(self, incident_id: str) -> Dict[str, Any]:
        """Fetch full incident by ID."""
        def _get():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,))
                        inc = cur.fetchone()
                        if not inc:
                            return None
                        
                        cur.execute("SELECT * FROM probable_causes WHERE incident_id = %s", (inc['id'],))
                        causes = cur.fetchall()
                        
                        cur.execute("SELECT * FROM recommended_steps WHERE incident_id = %s", (inc['id'],))
                        steps = cur.fetchall()
                        
                        return {
                            "incident": inc,
                            "probable_causes": causes,
                            "recommended_steps": steps
                        }
            except Exception as e:
                print(f"DB Error: {e}")
                return None
        return await asyncio.to_thread(_get)
        
    async def save_feedback(self, incident_id: str, actual_class: str, resolution: str, feedback: str):
        def _update():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            UPDATE incidents 
                            SET incident_class = %s, status = 'resolved', resolved_at = NOW()
                            WHERE incident_id = %s
                        """, (actual_class, incident_id))
                    conn.commit()
            except Exception as e:
                print(f"DB Error: {e}")
        await asyncio.to_thread(_update)
        
    async def get_unlearned_resolved_incidents(self) -> List[Dict[str, Any]]:
        def _get():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT * FROM incidents WHERE status = 'resolved' AND learned = FALSE")
                        return cur.fetchall()
            except Exception as e:
                print(f"DB Error: {e}")
                return []
        return await asyncio.to_thread(_get)
        
    async def mark_incident_learned(self, incident_id: str):
        def _mark():
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("UPDATE incidents SET learned = TRUE WHERE incident_id = %s", (incident_id,))
                    conn.commit()
            except Exception as e:
                print(f"DB Error: {e}")
        await asyncio.to_thread(_mark)

def seed_mem0_database():
    """Seed Mem0 with dummy data."""
    print("Seeding Mem0 memory...")
    client = MemoryClient()
    dummy_data = [
        {
            "messages": [{"role": "user", "content": "High latency (>600ms) on checkout-api. Root cause was an unoptimized database query deployed in v2.0."}],
            "user_id": "system_agent",
            "metadata": {"incident_id": "INC-801", "service": "checkout-api"}
        },
        {
            "messages": [{"role": "user", "content": "checkout-api pods crashing due to OOM errors. Reverted to previous version to mitigate."}],
            "user_id": "system_agent",
            "metadata": {"incident_id": "INC-742", "service": "checkout-api"}
        }
    ]
    for data in dummy_data:
        try:
            client.add(**data)
        except Exception as e:
            print(f"Failed to seed memory: {e}")
    print("Seeding complete.")
