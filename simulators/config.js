const dotenv = require('dotenv');
const path = require('path');

dotenv.config({
  path: path.join(__dirname, '.env')
});

const DEFAULT_API_URL =
  process.env.API_URL ||
  'http://localhost:3000/api/v1/logs/ingest';

const SOURCE_TYPES = [
  'windows',
  'linux',
  'apache',
  'nginx',
  'suricata',
  'snort',
  'firewall'
];

// Automatically discover organization credentials.
function loadOrganizationSources() {
  const organizations = {};

  for (const [key, value] of Object.entries(process.env)) {
    if (!key.endsWith('_SOURCE_ID') || !value) {
      continue;
    }

    const prefix = key.slice(
      0,
      -'_SOURCE_ID'.length
    );

    const authToken =
      process.env[`${prefix}_AUTH_TOKEN`];

    if (!authToken) {
      continue;
    }

    const separator = prefix.lastIndexOf('_');

    if (separator <= 0) {
      continue;
    }

    const organization = prefix
      .slice(0, separator)
      .toLowerCase();

    const type = prefix
      .slice(separator + 1)
      .toLowerCase();

    if (!SOURCE_TYPES.includes(type)) {
      continue;
    }

    if (!organizations[organization]) {
      organizations[organization] = {};
    }

    organizations[organization][type] = {
      sourceId: value,
      authToken
    };
  }

  return organizations;
}

const LOG_SOURCES = loadOrganizationSources();
console.log('\n========== SIMULATOR CONFIG ==========');

for (const [org, sources] of Object.entries(LOG_SOURCES)) {
  console.log(`Organization: ${org.toUpperCase()}`);

  for (const [type, source] of Object.entries(sources)) {
    console.log({
      type,
      sourceId: source.sourceId,
      tokenLoaded: Boolean(source.authToken)
    });
  }
}

console.log('======================================\n');


// Return a source only for the explicitly selected organization.
// This prevents a simulator from silently sending data to another tenant.
function getSimulatorSource(type) {
  const organization = String(process.env.SIMULATOR_ORG || '')
    .trim()
    .toLowerCase();

  if (!organization) {
    throw new Error(
      'SIMULATOR_ORG is missing. Set it in simulators/.env (for example: SIMULATOR_ORG=sdj).'
    );
  }

  const normalizedType = String(type || '').trim().toLowerCase();
  if (!SOURCE_TYPES.includes(normalizedType)) {
    throw new Error(`Unsupported simulator source type: ${type}`);
  }

  const source = getRandomSourceForOrg(organization, normalizedType);
  if (!source) {
    throw new Error(
      `No ${normalizedType} source credentials found for organization "${organization}".`
    );
  }

  return {
    ...source,
    organization
  };
}

// Select a random configured organization.
function getRandomOrganization() {
  const organizations = Object.keys(LOG_SOURCES);

  if (!organizations.length) {
    return null;
  }

  return organizations[
    Math.floor(Math.random() * organizations.length)
  ];
}

// Get a source belonging only to the requested organization.
function getRandomSourceForOrg(org, type) {
  const organization = String(org || '').toLowerCase();

  const sources = LOG_SOURCES[organization];

  if (!sources) {
    return null;
  }

  if (type) {
    return sources[String(type).toLowerCase()] || null;
  }

  const availableTypes = Object.keys(sources);

  if (!availableTypes.length) {
    return null;
  }

  const randomType =
    availableTypes[
      Math.floor(Math.random() * availableTypes.length)
    ];

  return sources[randomType];
}

// Select a random source and attach its organization.
function getRandomSource(type) {
  const organization = getRandomOrganization();

  if (!organization) {
    return null;
  }

  const source = getRandomSourceForOrg(
    organization,
    type
  );

  if (!source) {
    return null;
  }

  return {
    ...source,
    organization
  };
}

// Validate configuration.
function validateSources() {
  let valid = true;

  for (const [organization, sources] of Object.entries(LOG_SOURCES)) {
    for (const [type, source] of Object.entries(sources)) {
      if (!source.sourceId || !source.authToken) {
        console.error(
          `Missing credentials: ${organization}/${type}`
        );

        valid = false;
      }
    }
  }

  if (!Object.keys(LOG_SOURCES).length) {
    console.error('No organization sources configured.');
    valid = false;
  }

  return valid;
}

console.log(
  'Loaded organizations:',
  Object.keys(LOG_SOURCES)
);

module.exports = {
  DEFAULT_API_URL,
  LOG_SOURCES,
  GENERIC_SOURCES: {},

  getRandomOrganization,
  getSimulatorSource,
  getRandomSourceForOrg,
  getRandomSource,
  getRandomSourceForType: getRandomSource,

  validateSources
};