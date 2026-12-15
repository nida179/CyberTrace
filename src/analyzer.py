# This is a context manager

logs = []

# Read and parse network logs
with open ("data/network_logs.txt","r") as f:
    for line in f:
        logs.append(line.split())
        print(line.split())

# Append the logs in a list
print()
print("The New LOGS IN A LIST: ")

for evy in logs:
    print(evy)

# Extract the source IP and protocol
print()
print("ECTRACTING SOURCE IP AND PROTOCO: ")
tcp = 0
udp = 0
icmp = 0
total =  {"TCP":0,"UDP":0,"ICMP":0}

for log in logs:
    if (log[2] == "TCP"):
        total["TCP"] += 1
    elif (log[2]=="UDP"):
        total["UDP"]+=1
      
    elif (log[2]=="ICMP"):
        total["ICMP"]+=1
        


for key,value in total.items():
   print(key, value)


# Find the occurances of the source ip addresses
print()
print("FINDING THE OCCURANCES OF THE IP ADDRESS: ")
ip_count = {}

for log in logs:
    ip = log[0]

    if ip in ip_count:
        ip_count[ip] += 1
    else:
        ip_count[ip] = 1

for evry,count in ip_count.items():
    print(evry, count)

# get the most used frequency using the dictionary:
print()
print("MOST USED IP ADDRESS: ")
top_ip = None
highest_count = 0

for ip, count in ip_count.items():
    if (count > highest_count):
            highest_count = count
            top_ip = ip

print("Most Frequent IP: ", top_ip)
print("Occurances: ", highest_count)

# Detect the high trafic ip

sus = []

print()
print("CHEKING SUSPICIOUS IP ADDRESS: ")
for ip, count in ip_count.items():
    if(count > 2):
        print("Suspicious IP: ", ip)
        sus.append(ip)


# 7. Protocol analysis per IP

protocol_count = {}

for log in logs:
    ip = log[0]
    protocol = log[2]

    # Check if IP already exists
    if ip not in protocol_count:
        protocol_count[ip] = {}

    # Check if protocol already exists for this IP
    if protocol in protocol_count[ip]:
        protocol_count[ip][protocol] += 1
    else:
        protocol_count[ip][protocol] = 1

# Display results
for ip, protocols in protocol_count.items():
    print("\nIP Address:", ip)

    for protocol, count in protocols.items():
        print(protocol, ":", count)


# 8: Protocol based suspicious ip address
suspicious_protocols_ips = []

for ip,protocol in protocol_count.items():
    if ("ICMP" in protocol_count[ip]):
        if (protocol_count[ip]["ICMP"] > 0 ):
            suspicious_protocols_ips.append(ip)

print("Suspicious IPs: ")
for ip in suspicious_protocols_ips:
    print(ip)


# step 8: Combining suspicious indicators

suspicious_ips = []

for ip in sus:
    suspicious_ips.append(ip)

for ip in suspicious_protocols_ips:
    if ip not in suspicious_ips:
        suspicious_ips.append(ip)

print("Combined suspicious ips: ")
for susp_ips in suspicious_ips:
    print(susp_ips)


# step:10 Build a threat classification system 

threat_levels = {}
for ip in suspicious_ips:
    if ip in sus:
        if ip in suspicious_protocols_ips:
            threat_levels[ip] = "High"
            
        else:
           threat_levels[ip] = "Medium"

for ip,level in threat_levels.items():
    print(ip, level)