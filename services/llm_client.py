import os
import json
from typing import Dict, Any, List
from langchain_google_genai import ChatGoogleGenerativeAI
from dotenv import load_dotenv

load_dotenv()

class LLMClient:
    """LLM Client powered by Google Gemini."""
    
    def __init__(self):
        # Uses GEMINI_API_KEY from environment
        gemini_key = os.getenv("GEMINI_API_KEY")
        self.llm = ChatGoogleGenerativeAI(model="gemini-1.5-flash", temperature=0, google_api_key=gemini_key)
        self.pro_llm = ChatGoogleGenerativeAI(model="gemini-1.5-pro", temperature=0, google_api_key=gemini_key)
        
    async def classify(self, prompt: str) -> Dict[str, Any]:
        """Classify incident using prompt."""
        system_prompt = "You are an incident classifier. You must return only a valid JSON object with keys: 'class' (string), 'confidence' (float), and 'reasoning' (string). No markdown blocks."
        response = await self.llm.ainvoke([
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt}
        ])
        
        text = response.content.strip()
        if text.startswith("```json"):
            text = text[7:-3]
        elif text.startswith("```"):
            text = text[3:-3]
            
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {
                "class": "unknown",
                "confidence": 0.0,
                "reasoning": f"Failed to parse JSON: {text}"
            }
            
    async def embed(self, text: str) -> List[float]:
        """Not needed if using Mem0 directly for search, returning dummy."""
        return []
        
    async def analyze(self, prompt: str) -> Dict[str, Any]:
        """Analyze probable causes."""
        system_prompt = "You are an incident root cause analyzer. You must return only a valid JSON object with a key 'causes' containing a list of objects. Each object must have keys: 'cause' (string), 'confidence' (float), 'evidence' (string), and 'historical_precedent' (string). No markdown blocks."
        response = await self.pro_llm.ainvoke([
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt}
        ])
        
        text = response.content.strip()
        if text.startswith("```json"):
            text = text[7:-3]
        elif text.startswith("```"):
            text = text[3:-3]
            
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {
                "causes": []
            }
            
    async def generate(self, prompt: str) -> str:
        """General generation (impact/steps)."""
        response = await self.llm.ainvoke(prompt)
        
        text = response.content.strip()
        if text.startswith("```json"):
            text = text[7:-3]
        elif text.startswith("```"):
            text = text[3:-3]
            
        return text
