# User guide

## Where to start

1. Look at the **Dashboard**. The red number in the menu counts problems of Bilgewatch itself, for example a failed scan. Correct these first, because the results can be incomplete.
2. Work through the **Issues** from top to bottom.
3. Open **Actions**. One new image or one package update often resolves many findings.
4. Make an **exception** for a risk that you accept. Give a reason and an end date.

## Pages

| Page | Contents |
|---|---|
| Dashboard | Signs of an attack, urgent CVEs with the next step, targets with the most findings, problems of Bilgewatch, trend, and time until a fix |
| Issues | Combinations of problems that give an attacker a way in, the most dangerous first |
| Findings | Search and filters for all targets, and CSV export |
| Map | The path from a host through project, container and image to a package and a CVE |
| Actions | Newer images, old containers, newer versions, package fixes, base images, end of support and clean-up |
| Inventory | All targets with operating system, age and state, and one page for each Compose project |
| Hosts | All monitored servers with their groups and tags, the tab "Overview" with one tile for each server, and the tab "Missing updates" |
| Packages | Which targets contain a package, and in which version |
| Benchmark | The settings of all containers, compared with the CIS Docker Benchmark |
| Scans | The scans that run, the queue in the order of the work, and the history |
| Exceptions | Accepted risks and excluded targets |
| Settings | Scans, registries, backup, users, audit log, third-party tools and your account |

To go directly to a host, image, container, CVE or package, press Ctrl+K (Cmd+K on a Mac) or click "Search" in the menu. The search also knows the pages, the filters and the scans: type "scan" and a name to scan a target. The filters of the menu do not limit the results.

The menu has two filters for most pages. "In use" shows only targets in use, and "All" also shows images without a container. If you have more than one server, you can also select a host, a [group or tags](#groups-and-tags).

The page of each host, image, container and directory shows how its open findings changed in the last 90 days, from its first scan. The chart shows critical and high findings, or medium and low ones if there are no others. Click a severity to add or remove its line, and click a day to see which findings came or went. The chart on the dashboard works the same way. Some points are important:

- It does not count accepted findings, also not for the days before the exception. All findings have their present severity.
- If a resolved finding comes back, it counts only from this day.
- The page of a host has only the findings of the server itself. To see the trend with all its images and containers, select the host in the menu and open the dashboard.

The column "30 days" of the inventory shows the same trend as a small line, with the change of the critical and high findings. Click the column heading to see first where the number increased most. A target that is new has a shorter time, from its first scan. Each line has its own scale, so compare the numbers and not the heights.

To sort a table, click a column heading. A map symbol in a table opens the map for this entry.

## Issues

A finding is one problem. An issue combines findings into a possible path for an attacker. Bilgewatch reports these kinds:

| Kind | Severity |
|---|---|
| Signs of an attack with the severity High or Critical | Critical |
| Open container with a dangerous CVE and control of the host | Critical |
| Open container with an urgent CVE | Critical |
| Open container with a critical CVE that has a fix | High |
| Service of a host with an open port and an urgent CVE | Critical |
| Service of a host with an open port and a critical CVE that has a fix | High |
| Open container with control of the host, without a dangerous CVE | High |
| Open container with secrets in its image | High |
| Container with a database or administration port that is open to the network | High |
| Host with an open port of the Docker API without encryption | Critical |
| Host with an open port of a database | High |
| Host that you rated as open to the internet, with an open SSH port and a login with a password | High, or Critical if root can use a password or empty passwords are permitted |
| Host with other urgent CVEs for which an update is available | High |
| Open container with software without support | Medium |

"Dangerous" means an urgent CVE, or a critical CVE with a fix. "Open" means that other computers can connect to a port of the container. If the port is open only on the server itself, a reverse proxy could publish it. The severity is then one level lower. The issue goes away if you mark the container as internal.

Only CVEs that an attacker can use through the network count as a way into a container. A CVE with an unknown attack path also counts. A CVE that needs a program on the system stays a normal finding.

Below an issue, you see which other containers an attacker can get to through the same Docker network.

Bilgewatch calculates the issues from the open findings each time. An exception has an effect immediately, an update after the next scan.

### Groups and tags

If you monitor many servers, for example for different customers, put them in order on the page Hosts:

- **Groups** are a tree, for example "Customer A", below it "Office" and "Cloud", and below "Cloud" the providers. A host is in one group.
- **Tags** are for all other properties, for example "extranet", "web server" or "hypervisor". A host can have many of them.

An admin adds a group with "Add group" and puts a host into it with "Group and tags". A new tag starts with its first host and goes away with its last one. If you delete a group, its hosts and the groups in it move one level up.

The page Hosts shows the numbers of each group, together with all groups below it. Click a group, or select it in the menu, to see only its hosts on all pages, also in the report. If you also select tags, a host must have all of them.

Groups and tags only sort and filter. Each user of Bilgewatch sees all hosts, so do not use them to separate the access of customers.

### Overview of the hosts

The tab "Overview" of the page Hosts shows one tile for each server, below its group. The colour is the worst [issue](#issues) of the server with its images and containers. A server without an issue is green. It is grey if it has findings of the type "Act now" that are not a part of an issue. If Bilgewatch cannot examine a server without an issue, or one of its images or containers, or if its report is late, the tile has a striped line. Click a group to see only this group.

The page updates itself, and it has a button for the full screen. It shows the time of the last update, and a message if it has no connection. It does not keep the session, so a screen on a wall needs a new login after 12 hours without a click.

### Rate a host

On the page Hosts, you can tell who can connect to a server and how important it is. Each answer changes the severity of its issues by a maximum of one level:

| Rating | Effect |
|---|---|
| Important | One level higher |
| Not important | One level lower |
| Only own network | One level lower |
| Open to the internet | One level higher, but only for the issues of the server itself and its services, not of its containers |

Signs of an attack always stay critical.

You can also rate a group with "Change". All hosts in the group and in the groups below it use these answers. If a host or a group below has its own answer, this answer is more important. For example, a group "Cloud" is open to the internet, but one server in it is only in your own network. To give a host no special access or importance in such a group, select "Access not decided" or "Normal importance".

If you move a host to a different group, or delete a group, the host uses the rating of its new group.

## Act now

The dashboard shows the findings that you should correct first. These findings are urgent:

- Signs of an attack with the severity High or Critical.
- CVEs that attackers already use, from the list [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- CVEs with the severity High or Critical and an attack probability of 10% or more, from [EPSS](https://www.first.org/epss/).
- CVEs that the distribution rates as Medium, with a general CVSS score of 9 or more and an attack probability of 10% or more.

Targets with an open port come first. An older finding can become urgent later, for example when CISA adds the CVE. It then has the label "Newly urgent" for seven days.

## Work through a list

On the page Findings and in the tab "Findings" of a target, you can use the keyboard. `j` opens the next finding and `k` the previous one. `e` goes to the form for an exception, and `x` selects the row. If a different program uses these keys, turn them off below the list.

To accept some findings together, select "One row per finding", select the rows and click "Accept selected". The selection stays if you go to the next page of the list, but not if you change the filter.

## Path of an attacker

The details of a CVE show through which container an attacker can get to the package. With a red line, other computers can open a port of the container. With a dashed line, the port is open only on the server itself.

Bilgewatch does not read the rules of your reverse proxy. For this reason, you can set each container to public or internal. You find this setting in the details of a CVE and on the page of the container.

Bilgewatch does not know if the program in the container really uses the package. For a package on a host, it shows the open port of the service from this package. It does not know the rules of a firewall. [Detection](detection.md#services-of-a-server) has the limits.

## Actions

**Newer versions:** For images with a version tag, Bilgewatch looks for higher versions with the same form of tag. For `node:20-slim`, this can be `node:24-slim`. For official images, only versions with support count. If an image in use has no more support, Bilgewatch scans the candidates each week. You then see how many vulnerabilities stay after the change. For all other images, start the scan yourself.

**End of life:** This tab shows software whose support ended or ends in the next 180 days. It also shows images that get no new builds:

- "Not maintained" means that the repository on Docker Hub is archived, or that its description says so. Bilgewatch shows the text. It looks for English phrases and does not find all of them.
- "No new build" is only a hint. The image is older than 45 days, and its system packages have critical or high vulnerabilities with a fix. For a tag with a fixed version number, this is normal.

**Clean up:** This tab shows images and volumes that no container uses. Examine the contents of a volume before you delete it. A stopped project can still need its volume.

Bilgewatch shows commands only as text to copy. It does not start them.

## Images

The page of an image shows its findings, packages, layers with their build commands, and the base image. You can download an SBOM as CycloneDX or SPDX. It contains the packages that Trivy found and the programs that only Syft found. It does not contain vulnerabilities.

"Compare images" in the inventory shows the differences between the vulnerabilities of two images.

## Reports and export

The button "Report" on the dashboard makes a summary for one host, one project or all targets. With the filter in the menu, it can also be for a group or for the hosts with a tag. You can print it or save it as PDF. The page Findings has a CSV export.

## Exceptions

To accept a risk, open a finding and add an exception. It can apply to one target or to all targets, and to one package or file. When it ends, the finding is open again.

There are three ways to accept many findings with one reason:

| Task | How |
|---|---|
| Accept all vulnerabilities of a package, for example an old version of PHP | Open one of its findings. In the form, select "All vulnerabilities of ..." |
| Accept all findings of a list | On the page Findings, select "One row per finding", set the filters, and click "Accept all" |
| Accept the end of support | On the page Actions, open "End of life" and click "Accept" |

An exception for a package also accepts vulnerabilities that become known later, and the end of support of the package. For this reason, it has limits:

- It needs an end date in a maximum of one year.
- Vulnerabilities of the type "Act now" stay open. If attacks on an accepted vulnerability become known, it is open again.
- It does not accept secrets, wrong settings or signs of an attack.

"Accept all" applies to each type of finding, but only to the findings that are in the list now. Signs of an attack and findings of the type "Act now" are only included if you select this. If you do not select it, and attacks on an accepted vulnerability become known, it is open again.

To exclude a full target from the scans, open the target in the inventory.

## Copy for AI

Each finding and each issue has the button "Copy for AI". It copies a description in Markdown for an AI tool, with the affected servers, images, containers and packages. The text tells the tool to examine the problem read-only, to propose a solution, and to change something only after your approval.

This is an instruction, not a technical barrier. To be sure, start the tool without write access. Texts from images and databases can come from an attacker, so the copy marks them as data. When you paste the text, you send server names and paths to the provider of the tool.
