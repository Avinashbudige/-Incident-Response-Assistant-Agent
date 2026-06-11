import asyncio
from api.main import app, IncidentRequest, Severity
from httpx import AsyncClient
from services.stores import seed_mem0_database

async def main():
    print("Testing Incident Response Assistant pipeline locally...\n")
    seed_mem0_database()

    
    # Simulate a POST request body
    payload = {
        "alert_text": "High latency spike (>500ms) on checkout-api after deploying v2.1. Transactions are failing.",
        "service": "checkout-api",
        "severity_hint": "high",
        "source": "datadog"
    }
    
    print(f"Incoming Incident: {payload['alert_text']}\n")
    
    # We can test the FastAPI app directly using httpx.ASGITransport
    # But since we're just testing the logic, we can also directly call the endpoint function
    # Let's use httpx with an AsyncClient configured for the FastAPI app
    
    # httpx handles test clients easily
    # wait, httpx is not in requirements.txt. Let's just directly call the agent for simplicity.
    from api.main import agent
    
    request = IncidentRequest(**payload)
    
    try:
        response = await agent.analyze(request)
        print("Analysis Complete!")
        print("-------------------")
        print(f"Incident ID: {response['incident_id']}")
        print(f"Class: {response['incident_class']}")
        print(f"Confidence: {response['confidence']:.2f}")
        print(f"Requires Human Review: {response['requires_human_review']}")
        print(f"Safety Flags: {response['safety_flags']}")
        print("\nProbable Causes:")
        for cause in response['probable_causes']:
            print(f" - {cause.get('cause')} (Confidence: {cause.get('confidence')})")
        print(f"\nImpact Summary: {response['impact_summary']}")
        
        print("\nRecommended Steps:")
        for step in response['next_steps']:
            safe_str = "SAFE" if step.get('automation_safe') else "NOT SAFE"
            print(f" - [{safe_str}] {step.get('action')}")
            
    except Exception as e:
        print(f"Error during analysis: {e}")

if __name__ == "__main__":
    asyncio.run(main())
