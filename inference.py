import os
import json
from openai import OpenAI
from env import SecurityTriageEnv, Action

# --- LOAD LOCAL ENVIRONMENT VARIABLES ---
# This loads the .env file locally, but gracefully skips if not installed (like during the official hackathon grading)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# --- REQUIRED ENVIRONMENT VARIABLES ---
# Strictly pulling from the environment; no hardcoded keys.
API_BASE_URL = os.getenv("API_BASE_URL", "https://api.openai.com/v1")
MODEL_NAME = os.getenv("MODEL_NAME", "gpt-4o-mini")
HF_TOKEN = os.getenv("HF_TOKEN")

# ... (The rest of your run_task and main logic remains exactly the same below this) ...

def run_task(difficulty: str, client: OpenAI):
    """Runs a single task difficulty level and outputs strictly formatted logs."""
    env = SecurityTriageEnv(difficulty=difficulty)
    obs = env.reset()
    
    task_name = f"security-triage-{difficulty}"
    benchmark = "openenv-log-triage"
    
    # 1. Emit START line
    print(f"[START] task={task_name} env={benchmark} model={MODEL_NAME}")
    
    steps_taken = 0
    rewards_list = []
    done = False
    success = False
    
    # The environment has a max_steps of 3
    while not done and steps_taken < 3:
        steps_taken += 1
        error = "null"
        reward_val = 0.0
        
        # --- AGENT LOGIC ---
        # Format the current observation logs for the LLM
        log_text = "\n".join([f"{l.timestamp} | {l.ip_address} | {l.endpoint} | {l.status_code}" for l in obs.logs])
        
        prompt = f"""
        You are a Level 1 SOC Analyst. Review these server logs and identify any malicious IP addresses.
        Task Difficulty: {obs.task_difficulty}
        
        Logs:
        {log_text}
        
        Return ONLY a valid JSON array of strings containing the malicious IPs. Example: ["192.168.1.1"]
        If none are found, return an empty array: []
        """
        
        try:
            # Request inference from the model
            response = client.chat.completions.create(
                model=MODEL_NAME,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0
            )
            
            # Parse the model's response
            content = response.choices[0].message.content.strip()
            if content.startswith("```json"):
                content = content[7:-3].strip()
            elif content.startswith("```"):
                content = content[3:-3].strip()
                
            flagged_ips = json.loads(content)
            if not isinstance(flagged_ips, list):
                flagged_ips = []
                
            action_str = str(flagged_ips).replace("'", '"') # Format cleanly for the log
            
        except Exception as e:
            # If the model fails or outputs bad JSON, we fail gracefully
            flagged_ips = []
            action_str = "[]"
            error = f"'{str(e)}'"
        
        # --- ENVIRONMENT STEP ---
        action = Action(flagged_ips=flagged_ips, confidence_score=0.9)
        obs, reward, done, info = env.step(action)
        
        reward_val = reward.score
        rewards_list.append(f"{reward_val:.2f}")
        
        # 2. Emit EXACTLY formatted STEP line
        print(f"[STEP] step={steps_taken} action='{action_str}' reward={reward_val:.2f} done={str(done).lower()} error={error}")
        
    # --- EPISODE END ---
    # Calculate final score based on the average of all steps
    score = sum([float(r) for r in rewards_list]) / len(rewards_list) if rewards_list else 0.0
    success = score >= 0.8 # Arbitrary threshold for successful resolution
    rewards_str = ",".join(rewards_list)
    
    # 3. Emit END line
    print(f"[END] success={str(success).lower()} steps={steps_taken} score={score:.2f} rewards={rewards_str}")
    print("-" * 50)

if __name__ == "__main__":
    if not HF_TOKEN:
        print("Error: HF_TOKEN environment variable is not set.")
        print("Please set it to run inference: export HF_TOKEN='your_api_key'")
        exit(1)
        
    # Initialize the OpenAI client using the required variables
    client = OpenAI(
        base_url=API_BASE_URL,
        api_key=HF_TOKEN 
    )
    
    print("Starting OpenEnv Baseline Inference...\n")
    
    # Run through all 3 tasks to satisfy the minimum tasks requirement
    for difficulty_level in ["easy", "medium", "hard"]:
        run_task(difficulty_level, client)