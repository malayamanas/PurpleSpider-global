package server

import "github.com/malayamanas/PurpleSpider-global/config"

// Catalog of user-facing backend messages translated into the active output
// language. writeErr response text and some writeJSON error fields are English
// constants/literals; errCatalog keys them to their ko/zh/es/ja translations.
// English is the source and has no entry: a lookup miss, or English, returns the
// message unchanged.
//
// Format-string constants (%d, %s, %w ...) differ from the key once formatted, so
// callers translate the template with trMsg before passing it to fmt.Sprintf /
// fmt.Errorf.
//
// trMsg translates an English source message into the active output language.
// config.ActiveLanguage reflects the runtime setting (settings table), so the
// language a user picks applies immediately.
func trMsg(msg string) string {
	if m, ok := errCatalog[msg]; ok {
		if v, ok2 := m[config.ActiveLanguage()]; ok2 && v != "" {
			return v
		}
	}
	return msg
}

// loadOutputLanguage resolves the user-facing output language from the source of
// truth: the runtime setting (settings table) over config.Language() (PurpleSpider_LANG >
// config file > ko). Call it only to (re)fill the cache; it does a DB query and a
// config file read.
func (s *Server) loadOutputLanguage() string {
	if s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting(settingOutputLanguage); ok {
			if nv := config.NormalizeLanguage(v); nv != "" {
				return nv
			}
		}
	}
	return config.Language()
}

// outputLanguage returns the cached output language, resolving it on first use.
func (s *Server) outputLanguage() string {
	if v, ok := s.outputLang.Load().(string); ok && v != "" {
		return v
	}
	v := s.loadOutputLanguage()
	s.outputLang.Store(v)
	return v
}
