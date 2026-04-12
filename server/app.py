import sys
import os
import uvicorn
from fastapi import FastAPI, HTTPException

# Ensure the server can find env.py in the parent directory
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from env import SecurityTriageEnv, Action

app = FastAPI(title="OpenEnv Security Triage")
current_env = SecurityTriageEnv(difficulty="hard")

@app.get("/")
def health_check():
    return {"status": "ready", "environment": "openenv-log-triage"}

@app.post("/reset")
def reset_environment():
    try:
        obs = current_env.reset()
        return {"observation": obs.model_dump()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/step")
def step_environment(action: Action):
    try:
        obs, reward, done, info = current_env.step(action)
        return {
            "observation": obs.model_dump(),
            "reward": reward.model_dump(),
            "done": done,
            "info": info
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/state")
def state_environment():
    return current_env.state()

# Fix 1 & 2: Rename start() to main()
def main():
    uvicorn.run("server.app:app", host="0.0.0.0", port=7860)

# Fix 3: Add the standard Python execution block
if __name__ == "__main__":
    main()