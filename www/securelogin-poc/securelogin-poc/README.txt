SECURE LOGIN PoC (PHP, no MySQL, data saved in data/state.json)

SETUP
1. Copy the folder "securelogin-poc" into C:\laragon\www\
2. Start Laragon, open http://localhost/securelogin-poc/
Accounts: demo / Demo@123 , iman / Iman@123

DEMO SCRIPT (click "Reset demo data" first)
A) Normal login, real device and time             -> 0   Low     (first login saves baseline device)
B) Simulate new device                            -> 20  Low
C) Simulate new device + night                    -> 35  Medium
D) 3 wrong passwords, then correct password,
   simulate new device + night                    -> 55  High  (R2 20 + R3 20 + R4 15)
   Then press "Yes, it was me" -> device saved as known (confirm-first workflow)
   or "No, not me" -> session ended, password change required.
Note: with 3 rules the maximum is 55 (High). Critical needs the other rules (R1, R5).
