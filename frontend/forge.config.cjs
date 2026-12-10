module.exports = {
  packagerConfig: {
    asar: true,
    executableName: 'SCAMNEX',
    extraResource: ['dist'],
    icon: 'assets/scamnex',
  },
  makers: [
    {
      name: '@electron-forge/maker-squirrel',
      config: {
        name: 'SCAMNEX',
        authors: 'SCAMNEX',
        description: 'SCAMNEX scam analysis and threat intelligence desktop application.',
        setupIcon: 'assets/scamnex.ico',
        noMsi: true,
      },
    },
    {
      name: '@electron-forge/maker-zip',
      platforms: ['win32'],
    },
  ],
}
