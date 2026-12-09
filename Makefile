# Home SOC Lab - shortcuts
.PHONY: up down reset windows-data attack recon bruteforce postex status logs alerts

up:            ## start the whole lab (Splunk takes ~2-3 min to become healthy)
	docker compose up -d --build
	@echo "Splunk: http://localhost:8000  user: admin  password: see .env"

down:          ## stop everything (keeps indexed data)
	docker compose down

reset:         ## stop and DELETE all indexed data and endpoint logs
	docker compose down -v

windows-data:  ## download Windows attack datasets into data/windows
	./windows-data/fetch_datasets.sh

attack:        ## run the full Linux attack chain
	docker exec attacker /scenarios/run_all.sh

recon:      ; docker exec attacker /scenarios/01_recon.sh
bruteforce: ; docker exec attacker /scenarios/02_bruteforce.sh
postex:     ; docker exec attacker /scenarios/03_post_exploitation.sh

status:
	docker compose ps
	docker stats --no-stream

alerts:        ## regenerate Splunk alerts from detections/*.spl, then restart Splunk
	python3 scripts/gen_savedsearches.py
	docker restart splunk
