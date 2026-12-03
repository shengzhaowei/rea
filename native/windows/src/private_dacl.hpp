#pragma once

#include <cstdint>
#include <string>

namespace rea {

constexpr std::uint32_t kPrivateDaclAccessDenied = 5;

struct PrivateDaclReadback {
  bool hasAcl = false;
  std::uint32_t aceCount = 0;
  bool protectedDacl = false;
  bool tokenUserEqualsSystem = false;
  // The process token is an AppContainer: the private DACL must also allow
  // the caller's own package SID, or the container token has no matching ACE
  // and every object created with this DACL denies it (Win32 5).
  bool appContainer = false;
};

struct PrivateDaclTrusteeOutcome {
  bool ok = true;
  std::uint32_t win32Code = 0;
  std::string constraint;
};

inline std::string formatPrivateDaclTrusteeReadback(const char* constraint,
                                                    const PrivateDaclReadback& readback) {
  std::string text = constraint;
  text += "; ace_count=";
  text += readback.hasAcl ? std::to_string(readback.aceCount) : "absent";
  text += " protected=";
  text += readback.protectedDacl ? "1" : "0";
  text += " token_user_equals_system=";
  text += readback.tokenUserEqualsSystem ? "1" : "0";
  text += " app_container=";
  text += readback.appContainer ? "1" : "0";
  return text;
}

class PrivateDaclTrusteeVerifier {
 public:
  explicit PrivateDaclTrusteeVerifier(PrivateDaclReadback readback) noexcept
      : readback_(readback) {}

  PrivateDaclTrusteeOutcome verifyAceCount() const {
    // An AppContainer caller needs its own package SID as a third trustee;
    // every other caller keeps exactly two.
    const std::uint32_t expected = readback_.appContainer ? 3 : 2;
    if (!readback_.hasAcl || readback_.aceCount != expected) {
      return {false, kPrivateDaclAccessDenied,
              formatPrivateDaclTrusteeReadback("Private DACL contains unexpected trustees",
                                               readback_)};
    }
    return {};
  }

  // The process user can be SYSTEM, so one ACE can satisfy both trustee flags.
  // The package SID is accepted only for an AppContainer token; any other
  // caller that carries it is an unrelated principal.
  PrivateDaclTrusteeOutcome observeAce(bool isUser, bool isSystem,
                                       bool isAppContainerPackage) {
    const bool isPackage = readback_.appContainer && isAppContainerPackage;
    if (!isUser && !isSystem && !isPackage) {
      return {false, kPrivateDaclAccessDenied,
              formatPrivateDaclTrusteeReadback("Private DACL permits an unrelated principal",
                                               readback_)};
    }
    if (isUser) seenUser_ = true;
    if (isSystem) seenSystem_ = true;
    if (isPackage) seenAppContainerPackage_ = true;
    return {};
  }

  PrivateDaclTrusteeOutcome finish() const {
    if (!(seenUser_ && seenSystem_ &&
          (!readback_.appContainer || seenAppContainerPackage_))) {
      return {false, kPrivateDaclAccessDenied,
              formatPrivateDaclTrusteeReadback(
                  readback_.appContainer
                      ? "Private DACL must allow only current user, SYSTEM, and the caller's AppContainer package SID"
                      : "Private DACL must allow only current user and SYSTEM",
                  readback_)};
    }
    return {};
  }

 private:
  PrivateDaclReadback readback_;
  bool seenUser_ = false;
  bool seenSystem_ = false;
  bool seenAppContainerPackage_ = false;
};

}  // namespace rea
