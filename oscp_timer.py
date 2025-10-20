# src/oscp_timer.py
import time
import threading
from datetime import datetime, timedelta

class OSCPTimer:
    def __init__(self, total_hours=24):
        self.total_hours = total_hours
        self.start_time = None
        self.is_running = False
        self.machines_compromised = 0
        self.total_machines = 5  # Default OSCP exam machines
        self.notes = {}
        
    def start_exam(self):
        """Start the OSCP exam timer"""
        self.start_time = time.time()
        self.is_running = True
        self.machines_compromised = 0
        
        print(f"[Timer] OSCP exam started! You have {self.total_hours} hours.")
        print(f"[Timer] Exam ends at: {self.get_end_time()}")
        
        # Start background timer thread
        timer_thread = threading.Thread(target=self._run_timer)
        timer_thread.daemon = True
        timer_thread.start()
    
    def _run_timer(self):
        """Background timer thread"""
        while self.is_running:
            time.sleep(60)  # Update every minute
            if self.is_running:
                self.show_progress()
    
    def stop_exam(self):
        """Stop the exam timer"""
        self.is_running = False
        print("[Timer] Exam timer stopped.")
    
    def get_time_remaining(self):
        """Get remaining exam time in seconds"""
        if not self.start_time or not self.is_running:
            return 0
        
        elapsed = time.time() - self.start_time
        total_seconds = self.total_hours * 3600
        remaining = total_seconds - elapsed
        
        return max(0, remaining)
    
    def get_end_time(self):
        """Get exam end datetime"""
        if not self.start_time:
            return None
        
        end_time = datetime.now() + timedelta(hours=self.total_hours)
        return end_time.strftime("%Y-%m-%d %H:%M:%S")
    
    def add_machine(self, machine_name, points=25, notes=""):
        """Add a compromised machine"""
        self.machines_compromised += 1
        self.notes[machine_name] = {
            'compromised_at': datetime.now().isoformat(),
            'points': points,
            'notes': notes
        }
        
        print(f"[Timer] ✓ Machine compromised: {machine_name} ({points} points)")
        self.show_progress()
    
    def show_progress(self):
        """Show current exam progress"""
        if not self.is_running:
            return
        
        remaining = self.get_time_remaining()
        hours = int(remaining // 3600)
        minutes = int((remaining % 3600) // 60)
        
        progress = (self.machines_compromised / self.total_machines) * 100
        
        print(f"\n[Timer] Progress: {self.machines_compromised}/{self.total_machines} machines ({progress:.1f}%)")
        print(f"[Timer] Time remaining: {hours:02d}:{minutes:02d}")
        print(f"[Timer] Estimated points: {self.machines_compromised * 25}")
        
        # Calculate required pace
        if hours > 0:
            machines_per_hour = self.machines_compromised / (self.total_hours - hours)
            print(f"[Timer] Current pace: {machines_per_hour:.1f} machines/hour")
        
        print("-" * 50)
    
    def get_exam_summary(self):
        """Get complete exam summary"""
        if not self.start_time:
            return "Exam not started"
        
        remaining = self.get_time_remaining()
        hours = int(remaining // 3600)
        minutes = int((remaining % 3600) // 60)
        
        summary = {
            'start_time': datetime.fromtimestamp(self.start_time).isoformat(),
            'end_time': self.get_end_time(),
            'time_remaining': f"{hours:02d}:{minutes:02d}",
            'machines_compromised': self.machines_compromised,
            'total_machines': self.total_machines,
            'progress_percentage': (self.machines_compromised / self.total_machines) * 100,
            'estimated_points': self.machines_compromised * 25,
            'machine_notes': self.notes
        }
        
        return summary
    
    def set_total_machines(self, count):
        """Set total number of machines in exam"""
        self.total_machines = count
        print(f"[Timer] Total machines set to: {count}")
    
    def add_note(self, machine_name, note):
        """Add note for a machine"""
        if machine_name not in self.notes:
            self.notes[machine_name] = {
                'compromised_at': datetime.now().isoformat(),
                'points': 25,
                'notes': note
            }
        else:
            self.notes[machine_name]['notes'] = note
        
        print(f"[Timer] Note added for {machine_name}")
    
    def show_warnings(self):
        """Show time management warnings"""
        if not self.is_running:
            return
        
        remaining = self.get_time_remaining()
        hours = remaining / 3600
        
        if hours < 4:
            print("⚠️  WARNING: Less than 4 hours remaining! Focus on documentation.")
        elif hours < 8:
            print("⚠️  NOTE: Less than 8 hours remaining. Consider starting documentation soon.")
        
        # Calculate if on track for passing (assuming 70 points needed)
        points = self.machines_compromised * 25
        if points < 70 and hours < 12:
            needed = (70 - points) / 25
            print(f"⚠️  You need {needed:.1f} more machines to pass! Focus on easier targets.")

if __name__ == "__main__":
    timer = OSCPTimer()
    
    # Simulate exam
    print("OSCP Timer Demo:")
    timer.start_exam()
    time.sleep(1)
    timer.add_machine("Machine 1", 25, "SQLi + command injection")
    timer.add_machine("Machine 2", 25, "File upload + priv esc")
    time.sleep(1)
    timer.show_progress()
    timer.stop_exam()