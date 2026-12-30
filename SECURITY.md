# Security

## Telling about a problem

Please tell about it in private, with
[Report a vulnerability](https://github.com/PabloSoage/silobox/security/advisories/new), and not in an issue. Only the
last version gets corrections.

## What to expect

- Containers share the kernel with the computer. They are not a boundary as strong as a virtual machine, and hostile code
  should not run in them. The README says what each engine lets programs do.
- With `--isolation kernel`, on Linux, the programs of the container do not reach the kernel: silobox serves their calls, and
  Linux only lets their processes do the few that they need to have memory and to wait. A way to do any other call, or to open a
  file of the computer that was not given, is a vulnerability. What a processor tells by how long it takes is not covered.
- With `--isolation vm` the container has a Linux of its own in a virtual machine. A way for anything in it, even its kernel, to do something in the computer
  that the container was not given is a vulnerability. Who attends its disk, its network and its folders is a silobox that runs as you and is not closed in
  yet, so a fault there would have your rights.
- A way for a program in a Linux container to open files, registry keys, network connections or programs of the computer
  that its container was not given is a vulnerability. So is a file written outside its place by an image or an archive.
- On Linux, so is a way for a program in a container to act as anybody but the users of its container, to see the files
  of others, or to have capabilities outside. With `--privileged` only the last part of this holds, and as root nothing.
- On Android, and on Linux with `SILOBOX_PLAIN` or older than 5.12, containers are **not closed at all**, but on Linux those
  with `--read-only` whose user is root, which have namespaces: what they see is made up inside
  their own processes, and a program that wants to can get around it and do what silobox can do. In Android that is what
  the application can: its own files and the network, but nothing of the other applications.
  With `--sandbox` they are closed: Linux stops each of their calls that names a file, another process or a connection, and silobox, in
  a process of its own, does only those that the container may do. It needs Linux 5.9 or later, which is Android 12 in new phones. The numbers of
  other processes of the same user can still be seen.
- `--hardware` and `--device` give real hardware, and with it what that hardware can do: a card that reads the memory of the computer by itself can
  read all of it, unless the computer has an IOMMU that stops it. They do not go with `--sandbox`.
- With `--audit`, a way for a program to use the network, a device or a file of the computer without it being told, unless it first
  breaks silobox itself; and a way for a program to make the report do something when it is read.
- `audit --run` runs the program in Windows itself, as the user who asks, so what it does is told and not stopped, unless there is `--sandbox`.
  Ending what looks at it is told as a danger. What Windows does not tell is not in the report: what a program asks to a service
  is only seen in what is left when it ends.
  In Linux it is the same, by the probes of the kernel. A program that gets to be root, because you let it or by a fault, can take them away.
  What `--open-tls` leaves in `FILE.plain` has the passwords that the program sent: keep it as such. While it lasts, those who use OpenSSL or GnuTLS in the
  computer go through the probes too, though only what the program says is kept.
  With `--sandbox`, a way to write in a file that is not its own, to use a device that was not given with `--device`, or to have another program
  do it, is a vulnerability; the network of the computer, with what listens in `127.0.0.1`, is within its reach.
- With `--usb-only-read`, a way to change a device.
- With `--sandbox`, a way for a Linux container to change its image, to use any network that is not internal, or to get
  rights is a vulnerability too, in all the systems.
- Linux containers find the computer at `host.docker.internal`, and with it what only listens in `127.0.0.1`, as in Docker
  Desktop; in Docker for Linux they do not. So services of yours without a password are within their reach. `--no-host`,
  or `x-no-host: true` in a Compose file, closes that way, and `--network none` all of them. With `none` Windows and macOS themselves deny the network to all the
  processes of the container; `--no-host` is only what silobox does.
- Containers of different networks cannot reach each other, and those that only have networks made with
  `network create --internal` cannot get out: it is a vulnerability if they do. On Linux the kernel sees to it, with a bridge
  for each network. On Windows and macOS silobox does, in the process that serves the calls of the container, so somebody who took over that
  process could get around it; on macOS an internal one is also denied the internet by the system. With Windows images
  it is Windows, out of the container. It does not hold without namespaces (an internal one does not start there), nor for ports that are
  published on purpose.
- With `--proxy`, a way for a container to say something to the outside, or to ask for a name, without the proxy, but for what `--no-proxy` lets.
  This computer and the other containers of its networks are not the outside.
- A network of a card (`network create -d macvlan` or `ipvlan`, only for root in Linux) puts a container in that network as if it were another
  computer: all that is there can come to all its ports. The number of a VLAN is put by the computer, so a container cannot send
  anything to others. A small process, with the rights of root, makes those interfaces and does nothing else; without such
  networks it is not there.
- There is no service listening: silobox runs with the rights of who starts it, and only opens the ports asked for with `-p`.

## What is done about it

- What an image, an archive or a repository of git calls its files never decides where they go in the computer: names that
  Windows or macOS would understand in another way are changed or refused, and links on the way are not followed. Builds are attacked too at
  every change ([test](tests/build-attacks.sh)), as others have had it wrong. git itself, which has had such mistakes, only runs in a container.
- What has let programs out of other containers is tried here at every change, by attacking in the same way
  ([test](tests/attacks.sh)): links of the image that take a volume over what closes the rest (CVE-2025-31133,
  CVE-2025-52565, CVE-2025-52881), directories that silobox has open (CVE-2024-21626), its own program (CVE-2019-5736), and
  parts of the kernel that no container needs, as its ciphers (CVE-2026-31431) and the rules of packets (CVE-2026-23111).
- Programs of 32 bits of Intel ask for sockets in a way that a filter cannot look at. So that they work without opening those
  kinds, silobox makes the sockets for them, in their network and with their rights.

- Everything that comes from a registry is checked against its SHA-256 digest. Connections use TLS 1.3 when the server
  has it, and agree on keys with X25519 and ML-KEM-768 together, so that what is recorded today cannot be read later with
  a quantum computer. Servers without ML-KEM are still accepted, with X25519 alone.
- With `silobox trust add PREFIX --key FILE`, nothing of the images whose name starts so is downloaded unless one of those keys has signed
  them, as cosign does. A signature tells who has made an image, not that it is the last one: who controls the registry can still give an
  older one with a good signature, and a name with its digest (`image@sha256:...`) stops that too. Images that were already here, and those of `load` and
  `import`, are not looked at. With `.sif` as the prefix, files of Apptainer are only read if one of the keys has signed all that is used of them.
  What an encrypted one has is kept without encrypting in the folder of the user, that others cannot enter. Signatures without a key of one's own (of Fulcio) are not known.
- `silobox update` only takes files from GitHub, and checks the hash that it tells. It can also ask for two signatures of each package made
  outside GitHub, of Ed25519 and of ML-DSA-65, which a quantum computer cannot forge, and refuse it if any of them is not good. That starts with the first
  version built with a public key in [`release.pub`](crates/oci/src/release.pub), which is empty for now.
- Passwords of registries are kept by the Credential Manager of Windows, and by the
  keychain in macOS. On Linux they are in a file that only you can read.
- `cargo deny` looks for known vulnerabilities in the libraries at every change and every week, and the actions of the
  workflows are fixed to one commit.
