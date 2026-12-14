#!/bin/sh
LOGFILE=/tmp/log-$(date +%Y%m%d-%H%M)

: "${TITLE_SUCCESS:="restic success $1"}"
: "${TITLE_FAILURE:="restic fail $1"}"
: "${ADDR_SUCCESS:="user@example.invalid"}"
: "${ADDR_FAILURE:="user@example.invalid"}"

$1 >> $LOGFILE 2>&1
ec=$?

if [ $ec != "0" ]
then
	TITLE="$TITLE_FAILURE"
	ADDR="$ADDR_FAILURE"
else
	TITLE="$TITLE_SUCCESS"
	ADDR="$ADDR_SUCCESS"
fi

cat $LOGFILE | mail --subject="$TITLE" "$ADDR"
rm $LOGFILE
