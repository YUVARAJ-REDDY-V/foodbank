#!/usr/bin/env python3
"""
FoodBridge — Quick Start Script
Usage: python3 start.py
"""
import os, sys

BASE = os.path.dirname(os.path.abspath(__file__))

def main():
    print("\n" + "="*56)
    print("  🌱  FoodBridge — Community Food Bank Network")
    print("="*56)
    print("""
  ➜   Open browser at: http://localhost:5000

  Demo Credentials
  ┌──────────────┬───────────────────────────────┬──────────────┐
  │  Role        │  Email                        │  Password    │
  ├──────────────┼───────────────────────────────┼──────────────┤
  │  Admin       │  admin@foodbridge.org         │  Admin@123   │
  │  Staff       │  divya@foodbridge.org         │  Staff@123   │
  │  Donor       │  freshmart@store.com          │  Donor@123   │
  │  Donor       │  ramesh@bigbasket.com         │  Donor@123   │
  │  NGO         │  nisha@robinhoodarmy.com      │  Ngo@123     │
  │  NGO         │  pickup@akshayapatra.org      │  Ngo@123     │
  └──────────────┴───────────────────────────────┴──────────────┘

  Register new accounts at: http://localhost:5000 → Register tab
""")

    from app import app
    app.run(debug=False, port=5000, host="0.0.0.0")

if __name__ == "__main__":
    main()
