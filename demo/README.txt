Synthetic example of the scan file the PowerShell assessment writes (Sentinel_Assessment_Latest.json).
All names, dates and findings are invented. Regenerate with:
  python -c "import sys,json; sys.path.insert(0,'src'); from app import demo_data; json.dump(demo_data.build_sample_assessment(), open('demo/sample_assessment.json','w'), indent=2)"
The demo database is created in demo/data/ when the demo runs.
