#!/usr/bin/env bash
set -e

superset fab create-admin \
    --username admin \
    --firstname Admin \
    --lastname NIDS \
    --email admin@nids.local \
    --password admin

superset db upgrade
superset init