module.exports = {
  testEnvironment: 'jsdom',
  setupFilesAfterEach: ['<rootDir>/test/setup.js'],
  moduleNameMapper: { '^@/(.*)$': '<rootDir>/src/$1' },
};
