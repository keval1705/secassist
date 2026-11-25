// Multi-target engagement "project" management for SecAssist.
// Each project is a folder under <baseDir>/projects/<slug>, tracked in index.json.

const fs = require('fs');
const path = require('path');

// Path to the projects root folder.
function projectsRoot(baseDir) {
  return path.join(baseDir, 'projects');
}

// Path to the index file that tracks all projects + the active one.
function indexPath(baseDir) {
  return path.join(projectsRoot(baseDir), 'index.json');
}

// Normalise a name into a safe slug. Empty → 'project'.
function slugify(name) {
  const slug = String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
  return slug || 'project';
}

// Read index.json; never throws. Returns a safe default on missing/corrupt.
function listProjects(baseDir) {
  try {
    const raw = fs.readFileSync(indexPath(baseDir), 'utf8');
    const data = JSON.parse(raw);
    return {
      active: data?.active ?? null,
      projects: Array.isArray(data?.projects) ? data.projects : [],
    };
  } catch (err) {
    return { active: null, projects: [] };
  }
}

// Write the index back to disk, creating the projects folder if needed.
function writeIndex(baseDir, index) {
  fs.mkdirSync(projectsRoot(baseDir), { recursive: true });
  fs.writeFileSync(indexPath(baseDir), JSON.stringify(index, null, 2), 'utf8');
}

// Resolve a unique slug by appending -2, -3… against existing slugs.
function uniqueSlug(base, existing) {
  const taken = new Set(existing.map((p) => p?.slug));
  if (!taken.has(base)) {
    return base;
  }
  let suffix = 2;
  while (taken.has(`${base}-${suffix}`)) {
    suffix += 1;
  }
  return `${base}-${suffix}`;
}

// Absolute path to a project folder (no side effects).
function projectDir(baseDir, slug) {
  return path.join(projectsRoot(baseDir), slug);
}

// Create a new project folder + index entry, set it active, return the entry.
function createProject(baseDir, name) {
  const index = listProjects(baseDir);
  const slug = uniqueSlug(slugify(name), index.projects);

  fs.mkdirSync(projectDir(baseDir, slug), { recursive: true });

  const entry = {
    slug,
    name,
    createdAt: new Date().toISOString(),
  };

  index.projects.push(entry);
  index.active = slug;
  writeIndex(baseDir, index);

  return entry;
}

// Mark a slug active if it exists; otherwise leave active unchanged.
function setActive(baseDir, slug) {
  const index = listProjects(baseDir);
  const exists = index.projects.some((p) => p?.slug === slug);
  if (exists) {
    index.active = slug;
    writeIndex(baseDir, index);
  }
  return index;
}

module.exports = {
  slugify,
  listProjects,
  createProject,
  setActive,
  projectDir,
};
