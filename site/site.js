'use strict';
const $ = (id) => document.getElementById(id);
const make = (tag, text, name) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (name) e.className = name;
  return e;
};
const press = (all, one) => all.forEach((b) => b.setAttribute('aria-pressed', b === one));

// What is between a program and the processor, from above. A name says how each one looks.
const program = ['program', 'Your program', 'from a Linux image'];
const machine = (own) => [
  program,
  ['', 'A second kernel', 'a Linux of its own, kept up beside yours'],
  ['extra', 'The virtual machine', 'memory, disks and network apart from yours'],
  ['', own, ''],
];
const systems = {
  windows: {
    name: 'With a virtual machine',
    theirs: [...machine('Hyper-V'), ['', 'Windows', ''], ['floor', 'The processor', '']],
    ours: [program, ['', 'silobox', 'answers what it asks Linux for'], ['', 'Windows', ''], ['floor', 'The processor', 'runs its code as it is']],
    note: 'Docker Desktop keeps a Linux running in WSL 2 or Hyper-V. silobox needs neither turned on.',
  },
  mac: {
    name: 'With a virtual machine',
    theirs: [...machine('Virtualization of Apple'), ['', 'macOS', ''], ['floor', 'The processor', '']],
    ours: [program, ['', 'silobox', 'answers what it asks Linux for'], ['', 'macOS', ''], ['floor', 'The processor', 'runs its code as it is']],
    note: 'Docker Desktop and Colima start a Linux first. silobox runs images for arm64 straight on Apple Silicon.',
  },
  linux: {
    name: 'With Docker',
    theirs: [program, ['', 'Docker', 'a service that is always on, usually as root'], ['', 'Linux', ''], ['floor', 'The processor', '']],
    ours: [program, ['', 'Linux', ''], ['floor', 'The processor', '']],
    note: 'Here nobody needs a virtual machine. What goes away is the service: silobox is only a program that you start, without being root.',
  },
};
const build = (to, layers) => to.replaceChildren(...layers.map(([look, name, more], i) => {
  const layer = make('div', undefined, look);
  layer.append(make('b', name));
  if (more) layer.append(make('small', more));
  layer.style.animationDelay = `${(layers.length - 1 - i) * 60}ms`;
  return layer;
}));
const show = (name) => {
  const system = systems[name];
  $('theirs-name').textContent = system.name;
  build($('theirs'), system.theirs);
  build($('ours'), system.ours);
  $('lift-note').textContent = system.note;
};
const buttons = [...document.querySelectorAll('[data-system]')];
for (const b of buttons) b.onclick = () => { press(buttons, b); show(b.dataset.system); };
const here = navigator.userAgent;
const first = /Mac|iPhone|iPad/.test(here) ? 'mac' : /Linux|Android/.test(here) ? 'linux' : 'windows';
buttons.find((b) => b.dataset.system === first).click();

// Copied from the real thing. A line that starts with `$` is what is written, and one with `#` explains it.
const talks = [
  ['Run a server', `$ silobox run -d --name web -p 8080:80 nginx:alpine
fa56c1e0af61717d4c1e9a2ab99a06ec
$ silobox ps
CONTAINER     IMAGE                           COMMAND                         STATUS       PORTS        NAME
fa56c1e0af61  docker.io/library/nginx:alpine  /docker-entrypoint.sh nginx -…  up 1 second  8080:80/tcp  web
$ curl -sI http://localhost:8080
HTTP/1.1 200 OK
Server: nginx/1.31.11
Content-Type: text/html
Content-Length: 896
$ silobox rm -f web
web`],
  ['Ask where it is', `$ silobox run --rm alpine sh -c "cat /etc/os-release | head -3; nproc"
NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.25.1
32
$ silobox run --rm alpine uname -a
Linux 605f815460ca 6.6.0 #1 SMP silobox x86_64 Linux`],
  ['Build an image', `$ cat Dockerfile
FROM python:3.13-alpine
COPY hello.py /
CMD ["python", "/hello.py"]
$ silobox build -t hello .
[1/2] COPY hello.py /
[2/2] CMD ["python", "/hello.py"]
docker.io/library/hello:latest
$ silobox run --rm hello
built without a service`],
  ['A private network', `$ silobox network create --internal lab
lab
$ silobox run -d --name db --network lab redis:alpine
c65001808832ca583ff0946c62020a8c
$ silobox run --rm --network lab redis:alpine redis-cli -h db ping
PONG
# From inside lab, db answers. From outside, as it should be, it does not even exist:
$ silobox run --rm alpine ping -c 1 -W 1 db
ping: bad address 'db'`],
  ['Close it', `# What a hostile program would try. In a sandbox, every one has to fail, and does.
# To delete a file of the system:
$ silobox run --rm --sandbox alpine rm /etc/passwd
rm: can't remove '/etc/passwd': Read-only file system
# To reach the internet:
$ silobox run --rm --sandbox alpine ping -c 1 -W 1 1.1.1.1
PING 1.1.1.1 (1.1.1.1): 56 data bytes
ping: sendto: Network unreachable
# To mount other files over its own:
$ silobox run --rm --sandbox alpine mount -t tmpfs none /tmp
mount: permission denied (are you root?)`],
  ['Use an FPGA card', `$ silobox hardware
KIND  NAME                    WHAT IT IS               FILES                                      CONTAINERS
fpga  0                       u55c (xocl, 0000:b1:00)  /dev/dri/card1 /dev/dri/renderD128 …       a part
jtag  xfpga/xvc_pub.u45313.0                           /dev/xfpga/xvc_pub.u45313.0                all
$ silobox run --rm --hardware fpga xrt xbutil validate --batch -d 0000:b1:00.1
Test 1 [0000:b1:00.1]     : pcie-link
    Test Status           : [PASSED]
…
Test 5 [0000:b1:00.1]     : iops
    Details               : IOPS: 553790 (verify)
    Test Status           : [PASSED]
Test 6 [0000:b1:00.1]     : mem-bw
    Details               : Throughput (Type: HBM) (Bank count: 1) : 12099.5MB/s
    Test Status           : [PASSED]`],
];
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
let turn = 0;
const talk = async (text) => {
  const mine = ++turn;
  const screen = $('screen');
  screen.replaceChildren();
  for (const line of text.split('\n')) {
    const written = /^(\$) (.*)/.exec(line);
    if (line.startsWith('# ')) {
      screen.append(make('i', line), '\n');
      continue;
    }
    if (!written) {
      screen.append(`${line}\n`);
      continue;
    }
    const to = make('b');
    screen.append(`${written[1]} `, to, '\n');
    for (let i = 0; i <= written[2].length; i += 2) {
      if (still) break;
      to.textContent = written[2].slice(0, i);
      await new Promise((r) => setTimeout(r, 16));
      if (mine !== turn) return;
    }
    to.textContent = written[2];
  }
};
const picks = talks.map(([name, text]) => {
  const b = make('button', name);
  b.onclick = () => { press(picks, b); talk(text); };
  return b;
});
$('picks').append(...picks);
press(picks, picks[0]);
// Only once it is seen.
new IntersectionObserver((seen, eye) => {
  if (seen.some((s) => s.isIntersecting)) { eye.disconnect(); if (!turn) talk(talks[0][1]); }
}, { threshold: 0.3 }).observe($('screen'));

// The three times that are on the same scale.
const times = [
  ['Run a program, with network', 31, 179],
  ['The same without network', 24, 119],
  ['Another in one that is up', 4, 35],
];
for (const [name, ours, theirs] of times) {
  const row = make('div');
  const pair = make('div', undefined, 'pair');
  for (const [who, time, look] of [['silobox', ours, 'a'], ['Docker', theirs, 'b']]) {
    const bar = make('button');
    const fill = make('i', undefined, look);
    // The number needs its room too.
    fill.style.width = `calc((100% - 4.5rem) * ${time / 179})`;
    bar.append(fill, `${time} ms`);
    bar.setAttribute('aria-label', `${name}, ${who}: ${time} ms`);
    bar.onmouseenter = bar.onfocus = () => { $('tip').textContent = `${name}: ${who} takes ${time} ms. Docker takes ${(theirs / ours).toFixed(1)} times as long as silobox.`; };
    pair.append(bar);
  }
  row.append(make('span', name), pair);
  $('bars').append(row);
}

for (const b of document.querySelectorAll('.copy')) {
  b.onclick = async () => {
    await navigator.clipboard.writeText(b.previousElementSibling.textContent);
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = 'Copy'; }, 1500);
  };
}
