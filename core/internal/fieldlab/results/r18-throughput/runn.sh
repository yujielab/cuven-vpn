#!/bin/bash
# runn.sh NAME PATH MEASURES SOLOMON RIVALS : n=10, 10 s windows, 10 s outage
S=/tmp/claude-0/s/334270997055/scratchpad
name=$1; path=$2; meas=$3; sol=$4; riv=$5; shift 5
rm -rf $S/$name
cd /home/user/cuven-vpn/core
$S/bin/cuven-matrix -n 10 -maxruns 16 -window 10s -outage 10s -pages 5 -bin ~/.cache/cuven-fieldlab/bin -out $S/$name -paths $path -measures $meas -solomon "$sol" -rivals "$riv" "$@" > $S/$name.log 2>&1
echo "=== $name ($path; $meas) n=10" >> $S/results2.txt
python3 $S/sum.py < $S/$name/matrix-$path.json >> $S/results2.txt 2>&1
