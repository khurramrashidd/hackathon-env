import random
from typing import List, Dict, Optional
from pydantic import BaseModel, Field

# ==========================================
# 1. OPENENV SPEC: PYDANTIC MODELS
# ==========================================

class LogEntry(BaseModel):
    timestamp: str = Field(description="Time of the request in ISO 8601 format.")
    ip_address: str = Field(description="Source IP address of the request.")
    endpoint: str = Field(description="The API endpoint accessed (e.g., /v1/inference, /kdf/validate).")
    status_code: int = Field(description="HTTP response status code.")
    user_agent: str = Field(description="The client's user agent string.")

class Observation(BaseModel):
    logs: List[LogEntry] = Field(description="A batch of server access logs to analyze.")
    remaining_steps: int = Field(description="How many analysis steps the agent has left before the investigation closes.")
    task_difficulty: str = Field(description="The difficulty level of the current threat hunting task (easy, medium, hard).")

class Action(BaseModel):
    flagged_ips: List[str] = Field(description="A list of IP addresses the agent believes are malicious.")
    confidence_score: float = Field(default=1.0, description="Agent's confidence in its findings (0.0 to 1.0).")

class Reward(BaseModel):
    score: float = Field(description="Reward signal between 0.0 and 1.0.")
    feedback: str = Field(description="Grader feedback explaining the reward.")

# ==========================================
# 2. CORE ENVIRONMENT LOGIC
# ==========================================

class SecurityTriageEnv:
    def __init__(self, difficulty: str = "easy"):
        """
        Difficulty levels:
        - easy: Basic SSH/Auth brute force from a single IP.
        - medium: Distributed directory traversal/scraping.
        - hard: Low-and-slow data exfiltration mixed with heavy normal traffic.
        """
        self.difficulty = difficulty
        self.max_steps = 3
        self.current_step = 0
        self.malicious_ips = []
        self.log_database = []
        
        self._generate_scenario()

    def _generate_scenario(self):
        """Generates realistic server logs based on the selected difficulty."""
        self.log_database = []
        self.malicious_ips = []
        
        # Normal baseline traffic
        normal_ips = ["192.168.1.10", "192.168.1.15", "10.0.0.5"]
        for _ in range(20):
            self.log_database.append(LogEntry(
                timestamp=f"2026-04-12T10:{random.randint(10, 59)}:00Z",
                ip_address=random.choice(normal_ips),
                endpoint=random.choice(["/api/health", "/v1/inference", "/kdf/schema/read"]),
                status_code=200,
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
            ))

        # Inject Malicious Traffic based on Task Difficulty
        if self.difficulty == "easy":
            # Task 1: Obvious single-IP Auth Brute Force
            attacker_ip = "203.0.113.42"
            self.malicious_ips.append(attacker_ip)
            for _ in range(15):
                self.log_database.append(LogEntry(
                    timestamp=f"2026-04-12T10:15:{random.randint(10, 59)}Z",
                    ip_address=attacker_ip,
                    endpoint="/api/auth/login",
                    status_code=401, # Failed login
                    user_agent="python-requests/2.26.0"
                ))
                
        elif self.difficulty == "medium":
            # Task 2: Distributed Path Traversal
            attackers = ["198.51.100.1", "198.51.100.2"]
            self.malicious_ips.extend(attackers)
            for ip in attackers:
                for _ in range(5):
                    self.log_database.append(LogEntry(
                        timestamp=f"2026-04-12T10:{random.randint(20, 30)}:00Z",
                        ip_address=ip,
                        endpoint="/v1/models/../../../etc/passwd",
                        status_code=403,
                        user_agent="curl/7.68.0"
                    ))

        elif self.difficulty == "hard":
            # Task 3: Subtle, slow data exfiltration via massive payload downloads
            stealth_ip = "172.16.254.1"
            self.malicious_ips.append(stealth_ip)
            for _ in range(3):
                self.log_database.append(LogEntry(
                    timestamp=f"2026-04-12T10:{random.randint(40, 59)}:00Z",
                    ip_address=stealth_ip,
                    endpoint="/v1/export/database_dump.tar.gz",
                    status_code=200,
                    user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
                ))

        # Shuffle logs to simulate a real unsorted stream
        random.shuffle(self.log_database)

    def reset(self) -> Observation:
        """OpenEnv Spec: Reset the environment and return initial observation."""
        self.current_step = 0
        # Provide the first batch of logs (e.g., first 15 entries)
        initial_logs = self.log_database[:15]
        
        return Observation(
            logs=initial_logs,
            remaining_steps=self.max_steps - self.current_step,
            task_difficulty=self.difficulty
        )

    def step(self, action: Action) -> tuple[Observation, Reward, bool, dict]:
        """OpenEnv Spec: Process agent action, calculate reward, advance state."""
        self.current_step += 1
        done = False
        reward_score = 0.01 # Changed from 0.0 to satisfy strict (0, 1) bounds
        feedback = ""

        # Grader Logic: Calculate Precision and Recall for flagged IPs
        true_positives = set(action.flagged_ips).intersection(set(self.malicious_ips))
        false_positives = set(action.flagged_ips) - set(self.malicious_ips)
        
        if not action.flagged_ips:
            feedback = "No IPs flagged. Awaiting further analysis."
            reward_score = 0.01 # Strictly greater than 0.0
        else:
            base_score = (len(true_positives) * 0.5) - (len(false_positives) * 0.2)
            
            # Normalize score
            max_possible = len(self.malicious_ips) * 0.5
            raw_score = base_score / max_possible if max_possible > 0 else 0
            
            # THE FIX: Clamp the score strictly between 0.01 and 0.99
            reward_score = max(0.01, min(0.99, raw_score))
            
            if len(true_positives) == len(self.malicious_ips) and len(false_positives) == 0:
                feedback = "Perfect triage. All attackers isolated with no false positives."
                done = True # Task complete
            else:
                feedback = f"Identified {len(true_positives)} attackers, but had {len(false_positives)} false positives."

        if self.current_step >= self.max_steps:
            done = True
            if reward_score < 0.99:
                feedback += " Maximum steps reached. Investigation closed."

        # Fetch next batch of logs if not done
        next_log_batch = []
        if not done:
            start_idx = self.current_step * 15
            end_idx = start_idx + 15
            next_log_batch = self.log_database[start_idx:end_idx]

        obs = Observation(
            logs=next_log_batch,
            remaining_steps=self.max_steps - self.current_step,
            task_difficulty=self.difficulty
        )
        
        rwd = Reward(score=reward_score, feedback=feedback)
        
        return obs, rwd, done, {}

    def state(self) -> dict:
        """OpenEnv Spec: Return current internal state."""
        return {
            "current_step": self.current_step,
            "difficulty": self.difficulty,
            "total_attackers": len(self.malicious_ips)
        }