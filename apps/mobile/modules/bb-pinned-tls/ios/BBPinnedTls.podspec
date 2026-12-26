Pod::Spec.new do |s|
  s.name           = 'BBPinnedTls'
  s.version        = '1.0.0'
  s.summary        = 'Accepts a bb server by the key this phone paired with.'
  s.description    = s.summary
  s.license        = 'MIT'
  s.author         = 'bb'
  s.homepage       = 'https://getbb.app'
  s.platforms      = { :ios => '16.4' }
  s.swift_version  = '5.9'
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.dependency 'react-native-webview'
  install_modules_dependencies(s)

  s.source_files = '**/*.{h,m,swift}'
end
