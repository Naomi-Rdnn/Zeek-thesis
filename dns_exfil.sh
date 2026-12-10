#!/bin/bash
DOM=$1; QT=$2; N=$3; IV=$4
for i in $(seq 1 $N); do
  SUB=$(echo "$i-$RANDOM-$$" | md5sum | cut -c1-32)
  dig -b 10.0.151.142 @10.0.151.20 "$SUB.$DOM" "$QT" +tries=1 +time=2 +short >/dev/null 2>&1
  sleep "$IV"
done
