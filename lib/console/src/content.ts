// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The site's copy, as plain data, so the views stay about layout.

/** The source's home, where it's worked on: git.clusterlean.com. */
export const REPO_URL = "https://git.clusterlean.com/uzcode/uzcode";
export const CONTACT = "mailto:hg@evgnomon.org";

// What the Team plan costs; the Stripe price behind it is IAM's (iam/iam-stripe).
export const TEAM_PRICE = {
  amount: "€10",
  period: "per user a month",
};

// Who a user is, for the price: the people at the company, not their customers.
export const WHO_PAYS =
  "A user is someone at your company with a uzcode.ai account. The people " +
  "who use what you build don't count, and neither does anyone running " +
  "uzcode for themselves.";

// The line the paid plans are sold on.
export const PROMISE = "We help you run your clusters.";

export const PLANS = {
  individual: {
    name: "Individual",
    price: "Free",
    note: "All of uzcode, on your own nodes, run by you and your agents.",
    points: [
      "Every feature, freely distributed.",
      "Unlimited nodes, edge or Kubernetes.",
      "A private WireGuard mesh between your nodes.",
      "API access for your agents.",
    ],
  },
  team: {
    name: "Team",
    price: TEAM_PRICE.amount,
    note: "The same uzcode as Individual, with us lifting the heavy parts of getting your clusters working.",
    points: [
      "Every tool in Individual, and nothing locked away from it.",
      "We do the heavy lifting with you: setting up, upgrading, changing.",
      "Your clusters stay yours, on your nodes, run by you.",
      "You pay for the people on your team with a uzcode.ai account, nothing else.",
    ],
  },
  enterprise: {
    name: "Enterprise",
    price: "Let's talk",
    note: "Team, on your company's terms.",
    points: [
      "Everything in Team.",
      "We review what your agents plan to change in production.",
      "Someone who knows your setup to talk to.",
      "A contract, invoicing and terms that fit your company.",
    ],
  },
};

/**
 * The landing page, one screen per idea: ownership first, then the magic.
 * The screens' visuals (src/pages/home.tsx) are drawn around this copy.
 */
export const STORY = {
  hero: {
    title: "Ship real products from a prompt.",
    owned: "Unstoppable.",
    // Each thing you can lose, and why it doesn't stop you. The stars point at the notes.
    losses: [
      ["Lose your laptop.", "You don’t need more than a web browser."],
      ["Lose your cloud provider.", "You and your agent don’t need more than virtual machines anywhere, anytime."],
      ["Lose power.", "Coding sessions run on a self-healing Kubernetes cluster. Use solar power."],
      ["Lose your LLM.", "You and your agent switch to a new one."],
      ["Lose your expert.", "You have an RSI** agent."],
      ["Lose your data.", "You and your agent have multiple plug-and-play copies."],
      ["Lose your bank.", "You and your agent can also pay*** with Bitcoin and Lightning."],
      ["Lose us.", "You and your agent have free source under HGL*."],
      ["Lose your prompt.", "Don’t! Don’t!"],
    ],
    start: "Start building",
    inside: "See what’s inside",
    notes: [
      "* HGL General License. You can use, modify and distribute the software " +
        "without restriction, as long as you license your derivative work " +
        "under HGL upon distribution.",
      "** Recursive self-improvement. When a tool is missing, the agent can " +
        "add it, and it stays for next time. You and your agent continuously " +
        "improve, use and share it.",
      "*** Some workflows need endpoints. Set up your own with the free " +
        "source, or use uzcode’s to save time. Bitcoin is all it takes to pay " +
        "for them.",
    ],
  },
  problem: {
    title: "AI builds it. Then what?",
    body:
      "Most AI tools that build your app leave you with a prototype, not a " +
      "product. The ones that put it live run it on someone else's cloud. It's " +
      "yours to use, not yours to keep. They don't even need to flip a switch " +
      "to send you back past the stone age. Keeping it to themselves is enough.",
  },
  turn: {
    title: "Same prompt. Your ground.",
    body:
      "Same game, same moves: you talk, it gets built, it goes live. Only the " +
      "field is yours: your machines, your code, tools you're free to change. " +
      "Nobody can call the game off.",
  },
  machines: {
    title: "Any machine. Yours.",
    body:
      "Your laptop. A $5 VPS. Your company's hardware. Any cloud. Mix them " +
      "however you like, and they all join one private network.",
  },
  work: {
    title: "You own the servers and the code. We do the work.",
    body:
      "We help you connect them, then set up deploys, databases, DNS, mail, " +
      "secrets and monitoring on every one. No DevOps required. The end goal: " +
      "turn off anything that isn't yours.",
  },
  agent: {
    title: "It knows your servers, so it finishes the job.",
    body:
      "Most agent harnesses write code and stop there. This one sets up your " +
      "machines, so it can also deploy, connect, fix and keep things running. It " +
      "handles everything. You own everything.",
  },
  freedom: {
    title: "Move anytime. No license fees, however many servers.",
    body:
      "Switch clouds, add machines, bring your own harness. Nothing is rebuilt, " +
      "and nothing locks you in. The machines are yours to buy or rent; the " +
      "software on them is free under HGL.",
  },
  start: {
    title: "No servers? We'll help you get one.",
    body:
      "Pick a provider, or use a machine you already have. In a few minutes " +
      "it's yours, set up and ready.",
  },
  how: {
    eyebrow: "Ownership first. Then the magic.",
    steps: [
      "Create a free account.",
      "Bring a server, and we'll help you set it up.",
      "Say what you want, in the harness that comes with it or your own.",
    ],
  },
  close: {
    title: "Your code. Your servers. Your call.",
  },
  hglz: "Part of HGL/z — open AI owned by everyone →",
};

const BLOG = "https://evgnomon.org/posts";

/**
 * /why: why "Use Code and/or Make AGI.": where AI stands now, where it goes,
 * who may own it, and the principles HGL/z is built on. From the blog at
 * evgnomon.org, linked in `reading`.
 */
export const AGI = {
  tagline: "Use Code and/or Make AGI.",
  intro: [
    "uzcode is part of HGL/z: one platform as code, under HGL, that every " +
      "contribution merges back into. HGL/z is the AGI we can all build, and " +
      "own together.",
    "Start with a coding agent that comes with everything real software needs: " +
      "build, test, deploy, hosting, scaling and free license, already wired in. Nothing to install. " +
      "Open a browser, say what you want, and get an app that’s live today and ready for whatever comes next.",
  ],
  // Highlighted under the intro, a link to the code.
  openSource: "Freely distributed.",
  meaning: {
    q: "What does “Use Code and/or Make AGI” mean?",
    a:
      "HGL/z is AGI: one platform as code that observes, decides and acts, " +
      "built by everyone who uses it, in one branch everything merges back " +
      "into. uzcode is the part you can use today, and every tool you or " +
      "your agents add makes it more capable for everyone.",
  },
  kicker: "Why we make AGI.",
  title: "AGI is coming either way. What matters is whose it is.",
  now: {
    heading: "Now",
    points: [
      "AI is turning into infrastructure. Once hospitals, payments and offices " +
        "run on it, nobody can pull the plug, not even the people meant to " +
        "regulate it. Dependence is enough to make the off switch useless.",
      "Every check on AI is a task, and every task ends up with AI: it writes " +
        "the proposal, sums it up for the approver and audits the result. " +
        "Limits only hold if someone enforces them, and enforcing is a task too.",
      "Labor is losing its scarcity, and with it the say it gave us. Value " +
        "moves to whoever owns what stays scarce: energy, chips and access to " +
        "the models, today in a handful of companies.",
    ],
  },
  next: {
    heading: "Next",
    points: [
      "If a harmful AGI is possible, someone will try to build it. Stopping " +
        "halfway doesn’t make that go away; it only hands the most powerful " +
        "AI to whoever ignored the limits.",
      "A guardian AI doesn’t solve it either: who guards the guardian? So the " +
        "answer is an AGI that is as powerful as possible, needs no guardian " +
        "and is genuine, not because anyone confirmed it, but because that is " +
        "what it is.",
      "That AGI is built in the open, by everyone who uses it, so the most " +
        "powerful AI is the one that belongs to all of us.",
    ],
  },
  // The line the section is about, set apart.
  owner:
    "AGI is not something one entity builds and owns, unless that entity is " +
    "no one and/or everyone.",
  ownerNote:
    "No one owning it doesn’t mean nobody holds the controls; something " +
    "without an owner is taken by whoever is quickest. HGL/z has owners: " +
    "everyone who builds it. What nobody owns is its nature.",
  principlesTitle: "How we get there.",
  principles: [
    {
      tag: "HGL",
      title: "Open, and it stays open.",
      body:
        "Anyone may copy and change it. Once you distribute it, the whole " +
        "source goes to every user, free, under HGL, with no extra " +
        "restriction. No fork can close what it has to hand over.",
    },
    {
      tag: "z",
      title: "One branch, never built twice.",
      body:
        "Every fork starts from Z and every useful fork merges back. Need a " +
        "new function? Add the next block instead of starting a new project. " +
        "Each of us invests a little and gains everything already built.",
    },
    {
      tag: "protocol",
      title: "Built on, not taken over.",
      body:
        "Many repositories work as one when they speak the same interface " +
        "and protocol, wherever their code lives. You build on HGL/z the way " +
        "you build on a protocol, not to take control of it.",
    },
    {
      tag: "use",
      title: "Use is develop.",
      body:
        "You develop what you use and use what you develop. When a tool is " +
        "missing, you or your agent adds it to uz, and the next person " +
        "starts further ahead.",
    },
    {
      tag: "nodes",
      title: "No single off switch.",
      body:
        "It runs on your own nodes, at home, at the edge or in any cloud. " +
        "One switch for everyone is power over everyone, so there isn’t one " +
        "to capture.",
    },
    {
      tag: "btc",
      title: "Protected by BTC.",
      body:
        "Building HGL/z is paid in BTC, money no printer can dilute and no " +
        "one can easily take. It secures the time to build more, without " +
        "giving up anyone’s sovereignty, privacy or security.",
    },
  ],
  close: "Do HGL/z and/or BTC. Your choice.",
  reading: [
    { title: "HGL/z", href: `${BLOG}/hglz/` },
    { title: "Genuine AI", href: `${BLOG}/genuine-ai/` },
    { title: "Losing the Bottleneck", href: `${BLOG}/losing-the-bottleneck/` },
    { title: "The Printer Problem", href: `${BLOG}/printer-problem/` },
  ],
};

/** /docs: what's under the hood, for whoever wants to know how it works. */
export const INSIDE = {
  kicker: "How a prompt gets you there.",
  close: "Built so you never start over.",
  body:
    "Most software gets rebuilt on the way up: the laptop demo moves to a " +
    "hosting service, that moves to a cloud, and the cloud gets a platform " +
    "team. uzcode skips the rebuilds. From your first prompt, your agent " +
    "works on what big companies run on: real Linux nodes, a private " +
    "WireGuard mesh, Kubernetes, databases, DNS, mail and secrets. When you " +
    "grow, you add nodes. You never have to move to a new stack.",
  team:
    "It stays up because every node runs uzcoded, a small daemon that keeps " +
    "its host set up and fixes drift on its own. Your setup is config in your " +
    "own repo, so moving to another cloud or your own racks means applying " +
    "the same config somewhere else. And the work adds up: every tool is a uz " +
    "command that you, your team and your agents share, and when one is " +
    "missing, the agent adds it, so the next job starts further ahead.",
  ship: "Not just another coding agent. Everything a company runs on, and an agent that keeps adding to it.",
};

/** A few of uz's commands, shown on /docs in a terminal frame. */
export const TOOLS = [
  { cmd: "uz vm", does: "machines on your box or in a cloud" },
  { cmd: "uz net", does: "a private mesh, VPNs and DNS" },
  { cmd: "uz kube", does: "Kubernetes on your hosts" },
  { cmd: "uz image", does: "build, move and run images" },
  { cmd: "uz db", does: "databases, ready to use" },
  { cmd: "uz mail", does: "your own mail server" },
  { cmd: "uz secret", does: "secrets, kept encrypted" },
  { cmd: "uz ws", does: "a dev container for each of you" },
];

export const FEATURES = [
  {
    tag: "uz",
    title: "Every tool, one command.",
    body:
      "Machines, networks, Kubernetes, images, DNS, mail, storage, databases " +
      "and secrets, all behind uz. Your agent doesn't have to glue five " +
      "vendors together; it just runs the next command.",
  },
  {
    tag: "team",
    title: "Built for a team.",
    body:
      "You and your agents use the same uz, on the same nodes, each with keys " +
      "of your own. What one of you sets up is there for everyone else, so " +
      "nobody works it out twice.",
  },
  {
    tag: "nodes",
    title: "Bring any node.",
    body:
      "A box under your desk, a VPS, a rack in a shop or a cloud VM. Each one " +
      "runs one small daemon, uzcoded, and that's all it needs.",
  },
  {
    tag: "mesh",
    title: "A private network between them.",
    body:
      "Your nodes join a WireGuard mesh, so they talk to each other privately " +
      "wherever they are: at home, at the edge or in a cloud.",
  },
  {
    tag: "watch",
    title: "Watched from outside.",
    body:
      "Each node's daemon puts drift right on its own and checks in with " +
      "uzcode.ai, so when a whole cluster goes quiet, you see it.",
  },
  {
    tag: "open",
    title: "Freely distributed, no node meter.",
    body:
      "uzcode is freely distributed. Your own account is " +
      "free with two nodes or two hundred. You pay only when you'd like us to " +
      "lift the heavy parts with you, per person on your team, never per node.",
  },
];

export const FAQS = [
  {
    q: "Who owns it?",
    a:
      "Everyone who builds it, and no one alone. The code is under HGL, so " +
      "whoever distributes it hands over the whole source, free. Not us, " +
      "not any company, can close it or change what it is.",
  },
  {
    q: "Is it really free?",
    a:
      "Yes. Every feature is freely distributed, however many nodes you " +
      "add. Team adds no features. You pay for our effort: we lift the " +
      "heavy parts of getting your clusters working, for " + TEAM_PRICE.amount + " " +
      TEAM_PRICE.period + ".",
  },
  {
    q: "Who counts as a user?",
    a: WHO_PAYS + " However many clusters and nodes you run, the price only moves with your team.",
  },
  {
    q: "Do you host my cluster?",
    a:
      "No. Your clusters run on your own nodes, wherever they are, and you " +
      "run them. What you pay for is our effort while you do: we take on the " +
      "heavy parts with you, like setting up, upgrading and changing.",
  },
  {
    q: "What counts as a node?",
    a:
      "Any Linux machine you can run uzcoded on: an edge box, a VM, a " +
      "dedicated server, or a node in your Kubernetes cluster.",
  },
  {
    q: "What happens to my nodes if I cancel?",
    a:
      "Your nodes keep running exactly as they are; they never depended on " +
      "us. Once the period you paid for ends, we stop lifting the heavy parts and your " +
      "account goes back to Individual, with every tool you had.",
  },
  {
    q: "Can I run it all myself instead?",
    a:
      "Sure. uzcode is freely distributed, and Team has no tool Individual " +
      "doesn't. It just takes more of your own effort to get your clusters " +
      "working. If you'd like us to lift the heavy parts, that's Team.",
  },
];
