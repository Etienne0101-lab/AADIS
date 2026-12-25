.PHONY: test lab serve seed scan report docker sbom
test: ; python3 -m unittest discover -s tests -v
lab: ; python3 -m aadis --db :memory: lab
serve: ; python3 -m aadis serve --host 127.0.0.1 --port 8787
seed: ; python3 -m aadis seed
scan: ; python3 -m aadis scan
report: ; python3 -m aadis report
docker: ; docker build -t aadis:0.1.0 . && docker compose up -d aadis
sbom: ; python3 -c "import json;from aadis.veritas import sbom;print(json.dumps(sbom(),indent=2))"
