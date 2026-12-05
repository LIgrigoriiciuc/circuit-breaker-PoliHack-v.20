//! Big jobs that need the owner's yes: asking for one, and answering.

use anstream::println;

use crate::api::{Client, Result};
use crate::view;

const ACTOR: &str = "contractor_ion";
const TOKEN: &str = "tok-ion";
const STORES: [u32; 5] = [1, 2, 3, 4, 5];
const REASON: &str = "maintenance window";

/// A contractor asks to defrost five stores in one go.
pub fn request(client: &Client) -> Result<()> {
    println!("{ACTOR} asks to defrost stores 1-5 in one maintenance window.");
    let response = client.defrost_job(ACTOR, TOKEN, &STORES, REASON)?;
    view::print_decision("Stores 1-5", &response);
    if response.decision == "needs_approval" {
        println!();
        for approval in &client.state()?.pending_approvals {
            println!("{}", view::approval_line(approval));
        }
        println!("\nThe owner answers with `cb approve <id>` or `cb deny <id>`.");
    }
    Ok(())
}

pub fn answer(client: &Client, id: u64, approve: bool) -> Result<()> {
    let Some(response) = client.answer_approval(id, approve)? else {
        return Err(format!("nothing is waiting for approval under #{id}"));
    };
    let outcome = match (approve, response.decision.as_str()) {
        (false, _) => "Denied. Nothing was changed.".to_string(),
        (true, "allow") => format!("Approved and applied ({}).", response.reason),
        (true, _) => format!(
            "Not applied: {}. The request is still waiting.",
            response.reason
        ),
    };
    println!("{outcome}\n");
    view::print_budget(&client.state()?);
    Ok(())
}
