#  Synk Fetch The Flag 2026 CTF
## Overview

Synk Fetch The Flag is an annual CTF event hosted by Synk in partnership with expert security community members. This event last 24 hours. Participants can compete individually or in teams to solve challenges (you need to have business or work emails to register). The event was held on 12th February 2026.

## Purpose

The competition focuses on real world problem solving. It also ranges from begineer player (like me) to experienced practicioner seeking to deepen practical skills. There are several categories in this year, includes:

- Misc
- AI
- Crypto
- Forensics
- PWN
- Reverse Engineering
- Web

## Approach

As of lately, I'm interested in Blue Team, I decided to approach some of categories in this event that seems to correlate or cross path with Blue Team, so I tried to tackle some of Forensics Challenge.

## Forensics Challenge
### Questions

![Forensics_Challenge_Description](./images/question_overview.png)
![Detailed_Forensics_Sub_Questions](./images/question.png)

There are about 10 questions, and a file `Net-Traffic.pcap.zip`.

Starting out, I could have first identified the pcap file using `strings` `file` or else tools, before actually opening it with wireshark (altough I open the file to wireshark right away).

####  - How many decoy hosts are randomized in this reconnaissance evasion technique? - 
##### Analysis

This question is actually the last question I solved, because I still new to Forensics, so, Altough I search using AI or google, I haven't yet found the right way to solve this question, Altough when I opened the wireshark, there are lots and lots of ip both sources and destionations.

##### Method of Solving

I saw the format of the answer (`**`) and also  there are no limit of submissions, which I  think, if the answer would be number, it has to be two digits, and I started from the very least, which is 10 (which is unfortunate, it is wrong), Next I enter `11` which actually the correct answer.

##### Flag

`11`

#### - What is the real attacker IP address? - 
##### Analysis

As far as I know, at the time, I knew that there are lots of indicators to know which are the IP address of the attacker. One of which I knew is that in case of enumeration with automated scanning, there might be scenario where there are many 3-way-handshake SYN-SYN/ACK-ACK in the pcap or logs. There might also be some web request method either  POST or GET since it is the common method for exploiting Active Directory or near that area.

##### Method of Solving

 Since I don't  know yet the ip address of the attacker, I filtered `ip.src` on wireshark to filter the packets based on IP

![ip_src_filter](./images/ip_src_filter.png)

After going towards the end of the packets, I manually filter out the packet by looking up (backwards in time), to see if there are any request method, and I found `192.168.27`. To further confirm my guess,<br>I filter `ip.src == 192.168.1.27 && tcp.flags.syn == 1 && tcp.flags.ack == 0` to find out if IP `192.168.27` doing some automated scanning or web enumeration (connection attempts from IP `192.168.27`)

![tcp_initiation](./images/tcp_initiation.png)

Based on those results, I can conclude:

- There are multiple different request connection ranging from different ports which leads to indication of port scanning, most likely the IP of the attacker is `192.168.1.27`

- TCP connection first initiated by `192.168.1.27`, it is very likely that the attacker IP is the first one initiating TCP in this scenario

There could be more parameter, but I thought "why not try to submit?", and I submitted the answer `192.168.1.27`

##### Flag

`192.168.1.27`

####  - How many open ports did the attacker find? - 
##### Analysis

Theoritically, to find how many open ports did the attacker find, I need to know what is the IP of the victim, then I could filtered out the SYN and ACK  both 1 to the victim IP which means 3-ways-handshake is established a.k.a the attacker find the open ports . And since I am still newbie to this, and I got overwhelmed by the obfuscation of the many attacker IP going on here and there (I really need to learn much more), I have to make another way to get the flag.

##### Method of Solving

And so, I thought "maybe the attacker is on the same network address". Since the attacker obfuscate itself, there might be some reverse phsycology going on (I know., I watched lots of series and movies mystery. Pls don't judge me). And so I looked up and down through wireshark with the previous filter `ip.src`. 

Then, I found `192.168.1.23`, huh..?, same network.<br>Immediately I tried to filter `ip.src == 192.168.1.27 && ip.dst == 192.168.1.23 && tcp.flags.syn == 1 && tcp.flags.ack == 1`

![real_ip_attacker](./images/real_ip_att.png)

looks like `4` is the flag

##### Flag

`4`

#### - What web enumeration tool did the attacker use? -
##### Analysis

My first thoughts against this question is that web enumeration sometimes leave trace on the user agents or the heading of the request headers, and I might caught them in the `user agent` strings.

##### Method of Solving

And so I inspects the packages again. I filter `http` through the packets,

![web_enumeration](./images/web_enum.png)

and I found GET method request to an unusual string (for a directory). I further inspect by looking into the packet bytes view (rightmost tab in the bottom). And I found `User-Agent: gobuster /3.8`

##### Flag

`gobuster`

#### - What is the first endpoint discovered by the atacker? -
##### Analysis

Endpoints often can be seen in the request parameters. But since there are packet bytes viewer in wireshark, I thought "why not inspects some of the content of the requested endpoint?". 

##### Method of Solving

Because usually besides inspecting the request parameters to find the endpoint, I often look for majority of website talked about things that the endpoints intended or refer to (i.e `/contacts` often reveal contents about the contacts of the related person about particular website). So I did that in wireshark, still using `http` filter, in one of the many requested GET methods to victim IP (`192.168.1.23`), I found webpages (still in html code format), having content "About Us!", and the href tag above that shows `/about`

![first_endpoint](./images/first_endpoint.png)

##### Flag

`/about`

#### - What was the first file extension tested during the enumeration? - 
##### Analysis

"during the enumeration"<br>which there are still probability that the file being requested using web request method, either GET, POST, and so on. By that, `http` filter is still being used. 

##### Method of Solving

By not changing the filter on wireshark, I manually inspects packets as of the default format for the wireshark is from the latest to the current. And theoritically, the first request with file, is the flag. Then I found `.bash_history.html`, which has the extention of `html`

![first_extension](./images/first_extension.png)

##### Flag

`html`

#### - What is the full vulnerable request parameter used in the attack? - 
##### Analysis

"request parameter used in the attack"<br>request parameter also often in the query string. And by identifying packets with the previous `http` filter, I should find the query.

##### Method of Solving

In some common attacks scenario, request parameters lead to the execution of the attack either file upload, RCE, or such. So, what I did is I go to the end of the packets (where possibly the log ending in the attacker having access to victim), and manually inspect backwards (refer in time).<br>And I found `GET /read?file=%2Fetc%2Fpasswd HTTP/1.1`

![query_parameters](./images/query_param.png)

##### Flag

`file`

#### - What is the username discovered by the attacker? -
##### Analysis

There are possibilty that the attacker discovered username of the victim through previous request parameter. So the filter used is still `http`, and maybe I can tried to search for username or user parameters, since the attacker used that technique previously.

##### Method of Solving

Scrolling down couple of packets from previous packet inspections, it seems that I found the directory of a user, used within `file` parameters on previous attack technique by the attacker. I further investigate through the Request URI Query Parameter to double check, and yep, I found the username in<br>`file=%2Fhome%2Fzoro%2F.ssh%2Fauthorized_keys HTTP/1.1`

![username_discovered](./images/username_discovered.png)

##### Flag

`zoro`

#### - What authentication-related file did the attacker attempt to acccess? - 
##### Analysis

From the previous information, the username of the victim is used by the attacker within the query parameters to get the SSH public keys to make the attacker able to log in into the victim's computer without password. Hence, the attacker used the victims local file, I can identify or take notes that the attacker is using LFI Exploitation to gain access into the victim. And I also can identify further with the guess of either the attacker gain access using the `.ssh/authorized_keys`, or else (might be there are not an actual direcctory or the attacker needs some privelege to do that)

##### Method of Solving

From that, I can guess that the flag should be `/home/zoro/ssh/authorized_keys`. And later while I'm curious, I'm curious what happened, is the attacker gained access?. And I found that the victim actually do not have the directory that the attacker requested.<br>`[Err no 2] No such file or directory: '/home/zoro/ssh/authorized_keys'`<br> So, I guess the attacker have not gained access at this point.

![auth_related](./images/auth_related.png)

##### Flag

`/home/zoro/ssh/authorized_keys`

#### - What time (HH:MM:SS,MS) did the attacker start brute forcing for SSH? -
##### Analysis

So, the attacker decided to do brute force to gain access to the victim through SSH. Theoritically, the brute force starts with the fail attempt (or might be successfull attempt, altough it is rare for the first shot).

##### Method of Solving

Knowing that, I filter `ssh` in the wireshark. And thanks to wireshark default time sort mechanisms (I need to change the format of the timestamp though), I found the first error rightaway with the indication<br>`SSH: Protocol (SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13)` from the victim to the attacker, then I look into the time table from the previous packet (which is the first attempt of the attacker to brute force the victim).<br>`09:02:47,19`

![brute_ssh](./images/brute_ssh.png)

##### Flag

`09:02:47,19`

## Feedback

This was fun ctf afterall. And I really need to learn more about forensics (no doubt). But yeah, in the end, I managed to secure 1100 points by solving challenges in forensics and misc, that got me into 245/1539 teams in terms of leaderboard. Considering this is my first time and I'm solo (I'm  interested to join a team for next year CTF), it was not bad. Through some of other people write up that I've read and also my personal experience, this CTF featured real world scenario, which is nice. See you around! 