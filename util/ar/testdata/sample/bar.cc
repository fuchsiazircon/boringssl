extern "C" {
void foo();
void bar() {}
}

namespace bar_namespace {

void SomeExternalFunction();

void SomeFunction() {
  foo();
  SomeExternalFunction();
}

}  // namespace bar_namespace
// trigger the bot on this file