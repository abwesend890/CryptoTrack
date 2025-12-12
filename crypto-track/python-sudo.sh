#!/bin/bash

# This file allows to run python as sudo with pycharm. 
# Assure to add an visudo entry.
# Example: nico x1-c = (root) NOPASSWD: SETENV: /home/nico/.local/share/virtualenvs/master_thesis-Y2PcYYSV/bin/python
#	here, nico is the username and x1-c is the hostname
#	the path is pointing to the python virtual environment installed by pipenv (get the path with pipenv --py)
SCRIPT_DIR="$(dirname "$(realpath "$0")")"

sudo -E $(cd $SCRIPT_DIR && pipenv --py) "$@"

