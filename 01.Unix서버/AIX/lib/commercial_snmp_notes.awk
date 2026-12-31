# SNMP 지시자를 행 번호와 함께 원문 그대로 출력한다.
pick=="snmp_details" && !/^[[:space:]]*(#|$)/ {print NR "행 " $0}
