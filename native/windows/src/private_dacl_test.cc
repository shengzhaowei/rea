#include "private_dacl.hpp"

#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <string>
#include <tuple>
#include <utility>

namespace {

int failures = 0;

void expect(bool condition, const char* description) {
  if (condition) return;
  ++failures;
  std::cerr << "failed: " << description << '\n';
}

using AceMatch = std::tuple<bool, bool, bool>;

rea::PrivateDaclTrusteeOutcome evaluate(
    rea::PrivateDaclReadback readback,
    std::initializer_list<AceMatch> aces) {
  rea::PrivateDaclTrusteeVerifier verifier(readback);
  if (const auto countOutcome = verifier.verifyAceCount(); !countOutcome.ok)
    return countOutcome;
  for (const auto& [isUser, isSystem, isPackage] : aces) {
    if (const auto step = verifier.observeAce(isUser, isSystem, isPackage);
        !step.ok)
      return step;
  }
  return verifier.finish();
}

void testValidUserAndSystemPass() {
  const auto forward = evaluate({true, 2, true, false}, {{true, false, false}, {false, true, false}});
  expect(forward.ok && forward.win32Code == 0 && forward.constraint.empty(),
         "current user + SYSTEM passes in forward order");

  const auto reverse = evaluate({true, 2, false, false}, {{false, true, false}, {true, false, false}});
  expect(reverse.ok && reverse.win32Code == 0 && reverse.constraint.empty(),
         "SYSTEM + current user passes in reverse order");

  const auto systemToken = evaluate({true, 2, true, true}, {{true, true, false}, {true, true, false}});
  expect(systemToken.ok && systemToken.win32Code == 0 && systemToken.constraint.empty(),
         "process user equal to SYSTEM satisfies both trustee flags");
}

void testUnexpectedAceCountRefusals() {
  const auto single = evaluate({true, 1, true, true}, {{true, true, false}});
  expect(!single.ok && single.win32Code == rea::kPrivateDaclAccessDenied &&
             single.constraint ==
                 "Private DACL contains unexpected trustees; ace_count=1 protected=1 token_user_equals_system=1 app_container=0",
         "single-ACE DACL reports observed ace_count=1 and token_user_equals_system=1 with ERROR_ACCESS_DENIED");

  const auto three = evaluate({true, 3, true, false}, {{true, false, false}, {false, true, false}, {false, false, false}});
  expect(!three.ok && three.win32Code == rea::kPrivateDaclAccessDenied &&
             three.constraint ==
                 "Private DACL contains unexpected trustees; ace_count=3 protected=1 token_user_equals_system=0 app_container=0",
         "three-ACE DACL reports observed ace_count=3 with ERROR_ACCESS_DENIED");

  const auto absent = evaluate({false, 0, false, false}, {});
  expect(!absent.ok && absent.win32Code == rea::kPrivateDaclAccessDenied &&
             absent.constraint ==
                 "Private DACL contains unexpected trustees; ace_count=absent protected=0 token_user_equals_system=0 app_container=0",
         "null DACL reports ace_count=absent with ERROR_ACCESS_DENIED");
}

void testUnrelatedPrincipalRefusal() {
  const auto unrelatedSecond = evaluate({true, 2, true, false}, {{true, false, false}, {false, false, false}});
  expect(!unrelatedSecond.ok && unrelatedSecond.win32Code == rea::kPrivateDaclAccessDenied &&
             unrelatedSecond.constraint ==
                 "Private DACL permits an unrelated principal; ace_count=2 protected=1 token_user_equals_system=0 app_container=0",
         "unrelated second principal reports observed readback with ERROR_ACCESS_DENIED");

  const auto unrelatedFirst = evaluate({true, 2, false, false}, {{false, false, false}, {false, true, false}});
  expect(!unrelatedFirst.ok && unrelatedFirst.win32Code == rea::kPrivateDaclAccessDenied &&
             unrelatedFirst.constraint ==
                 "Private DACL permits an unrelated principal; ace_count=2 protected=0 token_user_equals_system=0 app_container=0",
         "unrelated first principal stops immediately with ERROR_ACCESS_DENIED");
}

void testMissingExpectedTrusteeRefusal() {
  const auto duplicateUser = evaluate({true, 2, true, false}, {{true, false, false}, {true, false, false}});
  expect(!duplicateUser.ok && duplicateUser.win32Code == rea::kPrivateDaclAccessDenied &&
             duplicateUser.constraint ==
                 "Private DACL must allow only current user and SYSTEM; ace_count=2 protected=1 token_user_equals_system=0 app_container=0",
         "missing SYSTEM trustee reports observed readback with ERROR_ACCESS_DENIED");

  const auto duplicateSystem = evaluate({true, 2, true, false}, {{false, true, false}, {false, true, false}});
  expect(!duplicateSystem.ok && duplicateSystem.win32Code == rea::kPrivateDaclAccessDenied &&
             duplicateSystem.constraint ==
                 "Private DACL must allow only current user and SYSTEM; ace_count=2 protected=1 token_user_equals_system=0 app_container=0",
         "missing current-user trustee reports observed readback with ERROR_ACCESS_DENIED");
}

void testValidAppContainerPass() {
  const auto forward = evaluate({true, 3, true, false, true},
                                {{true, false, false}, {false, true, false}, {false, false, true}});
  expect(forward.ok && forward.win32Code == 0 && forward.constraint.empty(),
         "current user + SYSTEM + package SID passes for an AppContainer token");

  const auto reverse = evaluate({true, 3, true, false, true},
                                {{false, false, true}, {false, true, false}, {true, false, false}});
  expect(reverse.ok && reverse.win32Code == 0 && reverse.constraint.empty(),
         "package SID + SYSTEM + current user passes in reverse order");

  const auto systemToken = evaluate({true, 3, true, true, true},
                                    {{true, true, false}, {true, true, false}, {false, false, true}});
  expect(systemToken.ok && systemToken.win32Code == 0 && systemToken.constraint.empty(),
         "process user equal to SYSTEM plus the package SID passes");
}

void testAppContainerAceCountRefusals() {
  const auto two = evaluate({true, 2, true, false, true}, {{true, false, false}, {false, true, false}});
  expect(!two.ok && two.win32Code == rea::kPrivateDaclAccessDenied &&
             two.constraint ==
                 "Private DACL contains unexpected trustees; ace_count=2 protected=1 token_user_equals_system=0 app_container=1",
         "two-ACE DACL under an AppContainer token reports the expected three with ERROR_ACCESS_DENIED");

  const auto four = evaluate({true, 4, true, false, true},
                             {{true, false, false}, {false, true, false}, {false, false, true}, {false, false, true}});
  expect(!four.ok && four.win32Code == rea::kPrivateDaclAccessDenied &&
             four.constraint ==
                 "Private DACL contains unexpected trustees; ace_count=4 protected=1 token_user_equals_system=0 app_container=1",
         "four-ACE DACL under an AppContainer token reports observed ace_count=4 with ERROR_ACCESS_DENIED");
}

void testAppContainerPackageRefusals() {
  const auto missingPackage = evaluate({true, 3, true, false, true},
                                       {{true, false, false}, {false, true, false}, {true, false, false}});
  expect(!missingPackage.ok && missingPackage.win32Code == rea::kPrivateDaclAccessDenied &&
             missingPackage.constraint ==
                 "Private DACL must allow only current user, SYSTEM, and the caller's AppContainer package SID; ace_count=3 protected=1 token_user_equals_system=0 app_container=1",
         "three-ACE DACL without the package SID reports the AppContainer trustee set with ERROR_ACCESS_DENIED");

  const auto unrelatedThird = evaluate({true, 3, true, false, true},
                                       {{true, false, false}, {false, true, false}, {false, false, false}});
  expect(!unrelatedThird.ok && unrelatedThird.win32Code == rea::kPrivateDaclAccessDenied &&
             unrelatedThird.constraint ==
                 "Private DACL permits an unrelated principal; ace_count=3 protected=1 token_user_equals_system=0 app_container=1",
         "unrelated third principal under an AppContainer token reports observed readback with ERROR_ACCESS_DENIED");

  const auto packageOutsideContainer = evaluate({true, 2, true, false, false},
                                                {{true, false, false}, {false, false, true}});
  expect(!packageOutsideContainer.ok &&
             packageOutsideContainer.win32Code == rea::kPrivateDaclAccessDenied &&
             packageOutsideContainer.constraint ==
                 "Private DACL permits an unrelated principal; ace_count=2 protected=1 token_user_equals_system=0 app_container=0",
         "package SID ACE for a non-AppContainer token is an unrelated principal");

  const auto missingSystem = evaluate({true, 3, true, false, true},
                                      {{true, false, false}, {false, false, true}, {false, false, true}});
  expect(!missingSystem.ok && missingSystem.win32Code == rea::kPrivateDaclAccessDenied &&
             missingSystem.constraint ==
                 "Private DACL must allow only current user, SYSTEM, and the caller's AppContainer package SID; ace_count=3 protected=1 token_user_equals_system=0 app_container=1",
         "missing SYSTEM trustee under an AppContainer token reports the AppContainer trustee set with ERROR_ACCESS_DENIED");
}

}  // namespace

int main() {
  testValidUserAndSystemPass();
  testUnexpectedAceCountRefusals();
  testUnrelatedPrincipalRefusal();
  testMissingExpectedTrusteeRefusal();
  testValidAppContainerPass();
  testAppContainerAceCountRefusals();
  testAppContainerPackageRefusals();
  if (failures != 0) {
    std::cerr << failures << " assertion(s) failed\n";
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
