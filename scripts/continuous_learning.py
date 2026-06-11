import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import asyncio
import json
from services.stores import IncidentStore
from mem0 import MemoryClient
from dotenv import load_dotenv

load_dotenv()

async def run_continuous_learning():
    """Scheduled background job to learn from resolved incidents."""
    print("Starting Continuous Learning Job...")
    store = IncidentStore()
    
    # Initialize Mem0
    try:
        mem0_client = MemoryClient()
    except Exception as e:
        print(f"Warning: Mem0 initialization failed. Is MEM0_API_KEY set? {e}")
        mem0_client = None
    
    unlearned = await store.get_unlearned_resolved_incidents()
    print(f"Found {len(unlearned)} unlearned resolved incidents.")
    
    if not unlearned:
        print("Nothing to learn. Exiting.")
        return
        
    # Load current few-shot examples
    examples_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'few_shot_examples.json')
    try:
        with open(examples_path, 'r') as f:
            examples = json.load(f)
    except FileNotFoundError:
        examples = []
        os.makedirs(os.path.dirname(examples_path), exist_ok=True)
        
    for inc in unlearned:
        inc_id = inc['incident_id']
        alert = inc['alert_text']
        inc_class = inc['incident_class']
        service = inc['service']
        
        # We assume resolution is verified by human
        resolution = "Resolved and verified by human operator." 
        
        print(f"Processing {inc_id}...")
        
        # 1. Add to Mem0 Long Term Memory
        if mem0_client:
            memory_content = f"Incident Alert: {alert} | Verified Classification: {inc_class} | Resolution: {resolution}"
            try:
                mem0_client.add(
                    messages=[{"role": "user", "content": memory_content}],
                    user_id="system_agent",
                    metadata={"incident_id": inc_id, "service": service, "type": "verified_resolution"}
                )
            except Exception as e:
                print(f"Failed to add {inc_id} to Mem0: {e}")
            
        # 2. Add to few-shot prompt examples for the classifier agent
        # Avoid exact duplicates
        if not any(ex.get('alert') == alert for ex in examples):
            examples.append({
                "alert": alert,
                "service": service,
                "class": inc_class,
                "reasoning": "Human verified classification."
            })
            
        # Mark as learned in PostgreSQL so we don't process it tomorrow
        await store.mark_incident_learned(inc_id)
        
    # Cap examples to 10 most recent to prevent prompt explosion and latency
    examples = examples[-10:]
    with open(examples_path, 'w') as f:
        json.dump(examples, f, indent=4)
        
    print("Continuous Learning Job completed successfully.")

if __name__ == "__main__":
    asyncio.run(run_continuous_learning())
